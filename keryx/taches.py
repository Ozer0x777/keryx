"""Registre des tâches de fond, baux d'exécution unique et arrêt propre (ADR-0043).

Chaque tâche périodique de Keryx est déclarée une fois dans registre() : son nom, son intervalle (un réglage de
keryx/config.py), sa fonction. Un Executeur les fait tourner, un fil par tâche, dans le processus désigné par
KERYX_TACHES : l'API (« api ») ou la commande `keryx worker` (« worker »). Aucune commande en ligne n'en démarre.

Exécution unique. Avant chaque passage, l'exécuteur prend le bail de la tâche dans la table taches_fond, par une mise
à jour conditionnelle : une seule transaction l'obtient, sous SQLite comme sous PostgreSQL, que les concurrents soient
des fils du même processus ou d'autres processus. Le bail porte une échéance, renouvelée au tiers de sa durée tant que
le passage dure ; il est rendu à la fin du passage. Un processus tué sans rendre son bail le laisse expirer : un autre
le reprend alors (colonne `reprises`). Un passage dont le bail n'est pas obtenu est sauté, sans attente.

Arrêt propre. Executeur.arreter() : plus aucun passage ne commence, les passages en cours se terminent et rendent leur
bail, dans la limite de KERYX_TACHES_ARRET_S ; un passage encore en cours à l'échéance garde son bail, qui expirera
seul (le rendre laisserait un autre processus commencer pendant que celui-ci travaille encore).

Bail perdu. Si le renouvellement est refusé (bail repris) ou reste impossible jusqu'à l'échéance (base injoignable de
ce processus), le passage en cours en est averti par son signal d'arrêt : il s'arrête à sa prochaine unité de travail
et son résultat est une erreur (« BailPerdu »), jamais « faite ». Une fonction qui ne consulte pas ce signal va au
bout de son unité de travail en cours.

État. La ligne de chaque tâche garde le début, la fin, la durée et le résultat de son dernier passage, et le processus
qui tient le bail : « État du système » et `keryx worker --etat` les lisent.

Les baux se comparent à l'horloge de la base (ADR-0048, constat A10). Le reste de Keryx suit celle du processus : les
machines qui partagent une base doivent être à l'heure (NTP) ; « État du système » affiche l'écart.

[PDIS IV.3.8.d, IV.5.1.e ; OWASP ASVS 5.0.0 15.4.1, 15.4.2, 15.4.3, 16.3.4]
"""
from __future__ import annotations

import contextlib
import logging
import os
import socket
import threading
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Callable

from sqlalchemy import case, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from .config import Settings, mode_taches
from .db import horloge
from .ids import as_utc, rfc3339, utcnow, uuid7
from .models import TacheDemande, TacheFond

log = logging.getLogger("keryx.taches")

# Noms des tâches du registre (clé primaire de taches_fond, libellés de l'interface).
ENVOI, RELANCE, ASTREINTE, SEUILS, PARC = ("notifications-envoi", "notifications-relance", "astreinte",
                                           "reglages-seuils", "parc-wazuh")
FINDINGS = "findings-wazuh5"            # réception des alertes de Wazuh 5, lues dans l'indexeur des clients (ADR-0047)
RATTRAPAGE = "rattrapage-wazuh4"        # alertes de Wazuh 4.x que l'envoi n'a pas apportées, relues dans l'indexeur (ADR-0049)
ANALYSE, SYNCHRO, EXPORT, DEMANDES = "analyse-llm", "synchro-portails", "export-audit", "demandes-api"
CONTROLE = "controle-journal"

# Relève des demandes de l'API par le worker, en secondes.
DEMANDES_S = 1
# Une demande que personne n'a prise est abandonnée : par l'API après DEMANDE_PRISE_S, par le worker après
# DEMANDE_PEREMPTION_S (API arrêtée entre-temps). Les lignes sont supprimées après DEMANDE_CONSERVATION.
DEMANDE_PRISE_S = 15.0
DEMANDE_PEREMPTION_S = 60
DEMANDE_CONSERVATION = timedelta(days=1)
# « En retard » : aucun passage commencé depuis trois intervalles, plus cette marge.
MARGE_RETARD_S = 60


class Occupee(RuntimeError):
    """Le bail de la tâche est tenu par une autre exécution et n'a pas été obtenu dans le délai."""


class Passage:
    """Ce qu'une fonction de tâche reçoit, et ce qu'elle peut demander pour la suite. `arret` : posé quand le
    processus s'arrête ou quand le bail du passage est perdu (`bail_perdu` : une autre exécution a pu commencer), à
    consulter entre deux unités de travail. `attente` : secondes avant le passage suivant, à la
    place de l'intervalle ; `ferme` : cette attente n'est pas abrégée par un réveil. `erreur` : le passage a échoué
    sans lever d'exception (le motif court va dans l'état de la tâche)."""

    def __init__(self, arret: threading.Event) -> None:
        self.arret = arret
        self.bail_perdu = False
        self.attente: float | None = None
        self.ferme = False
        self.erreur: str | None = None


@dataclass
class Tache:
    """Une tâche périodique. `intervalle_s` vient du réglage `variable` (0 : coupée). `possible` : faux quand le
    mode ou un réglage l'exclut (analyse sans modèle, synchronisation hors console). `reveil` : événement qui avance
    le passage suivant ; `sonde` : valeur lue en base toutes les deux secondes, dont un changement fait de même (le
    réveil d'un autre processus). `secours_s` : intervalle quand la tâche est forcée avec un réglage à zéro."""
    nom: str
    fonction: Callable[[Passage], None]
    intervalle_s: int
    variable: str | None = None
    possible: bool = True
    reveil: threading.Event | None = None
    sonde: Callable[[], object] | None = None
    secours_s: int = 5

    @property
    def active(self) -> bool:
        return self.possible and self.intervalle_s > 0


# ---------------------------------------------------------------------------------------------- baux
def prendre(SessionLocal, nom: str, detenteur: str, bail_s: float) -> str | None:
    """Prend le bail de la tâche s'il est libre ou expiré. Renvoie le jeton de cette exécution, ou None : une autre
    exécution le tient. Mise à jour conditionnelle, validée avant tout travail."""
    jeton = uuid7()
    with SessionLocal() as db:
        now = horloge(db)      # l'heure de la base : une machine en avance ne reprend pas un bail encore tenu ailleurs
        valeurs = {"jeton": jeton, "detenteur": detenteur[:120], "pris_at": now,
                   "bail_expire_at": now + timedelta(seconds=bail_s), "dernier_debut_at": now,
                   "dernier_detenteur": detenteur[:120]}
        pris = db.execute(update(TacheFond)
                          .where(TacheFond.nom == nom, or_(TacheFond.jeton.is_(None), TacheFond.bail_expire_at < now))
                          .values(reprises=TacheFond.reprises + case((TacheFond.jeton.is_not(None), 1), else_=0), **valeurs)
                          .execution_options(synchronize_session=False)).rowcount
        if pris:
            db.commit()
            return jeton
        if db.scalar(select(func.count()).select_from(TacheFond).where(TacheFond.nom == nom)):
            db.rollback()
            return None
        db.add(TacheFond(nom=nom, inscrite_at=now, **valeurs))      # premier passage de cette tâche sur cette base
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            return None
        return jeton


def renouveler(SessionLocal, nom: str, jeton: str, bail_s: float) -> bool:
    """Repousse l'échéance du bail. Faux : le bail n'est plus celui de cette exécution (expiré puis repris)."""
    with SessionLocal() as db:
        fait = db.execute(update(TacheFond).where(TacheFond.nom == nom, TacheFond.jeton == jeton)
                          .values(bail_expire_at=horloge(db) + timedelta(seconds=bail_s))
                          .execution_options(synchronize_session=False)).rowcount
        db.commit()
        return bool(fait)


def rendre(SessionLocal, nom: str, jeton: str, duree_ms: int, erreur: str | None) -> bool:
    """Rend le bail et inscrit le résultat du passage. Faux : le bail avait été repris, rien n'est modifié."""
    now = utcnow()
    valeurs = {"jeton": None, "detenteur": None, "pris_at": None, "bail_expire_at": None, "dernier_fin_at": now,
               "duree_ms": duree_ms, "executions": TacheFond.executions + 1}
    if erreur:
        valeurs.update(echecs=TacheFond.echecs + 1, derniere_erreur=erreur[:120], derniere_erreur_at=now)
    else:
        valeurs.update(dernier_succes_at=now)
    with SessionLocal() as db:
        fait = db.execute(update(TacheFond).where(TacheFond.nom == nom, TacheFond.jeton == jeton).values(**valeurs)
                          .execution_options(synchronize_session=False)).rowcount
        db.commit()
    if not fait:
        log.warning("Tâche de fond %s : bail repris par un autre processus avant la fin de ce passage (passage plus "
                    "long que le bail sans renouvellement possible).", nom)
    return bool(fait)


# ---------------------------------------------------------------------------------------------- exécuteur
class Executeur:
    """Fait tourner les tâches d'un registre dans ce processus : un fil par tâche, un bail par passage, un fil de
    renouvellement des baux. Construit par create_app ; démarré par l'API (mode « api ») ou par `keryx worker`."""

    PAS_S = 1.0        # granularité de l'attente : l'arrêt est vu au plus tard après ce délai
    SONDE_S = 2.0      # période de lecture des sondes

    def __init__(self, SessionLocal, settings: Settings, taches: list[Tache], role: str = "api") -> None:
        self.SessionLocal = SessionLocal
        self.taches: dict[str, Tache] = {t.nom: t for t in taches}
        self.bail_s: float = settings.taches_bail_s
        self.arret_s: float = settings.taches_arret_s
        self.seulement: set[str] | None = None
        self.forcer = False
        self.nommer(role)
        self._arret = threading.Event()
        self._fin_gardien = threading.Event()
        self._verrou = threading.Lock()
        self._fils: dict[str, threading.Thread] = {}
        self._baux: dict[str, str] = {}          # tâche : jeton du bail tenu par ce processus
        self._echeances: dict[str, float] = {}   # tâche : échéance connue de ce bail (horloge monotone)
        self._passages: dict[str, Passage] = {}  # tâche : passage en cours sous ce bail
        self._reperes: dict[str, object] = {}    # tâche : dernière valeur lue par sa sonde
        self._gardien: threading.Thread | None = None
        self._demarre = False

    def nommer(self, role: str) -> None:
        """Nom de ce processus dans l'état des tâches : machine, numéro de processus, rôle (api, worker, cli)."""
        self.role = role
        self.instance = f"{socket.gethostname()}:{os.getpid()}:{role}"[:120]

    def restreindre(self, noms: list[str], forcer: bool = False) -> None:
        """Ne fait tourner que ces tâches. `forcer` : même si leur intervalle est réglé à zéro (commande
        `keryx travailleur-llm`, dont c'était le rôle avec KERYX_LLM_POLL_S=0)."""
        inconnues = sorted(set(noms) - set(self.taches))
        if inconnues:
            raise ValueError("Tâche inconnue : " + ", ".join(inconnues))
        self.seulement, self.forcer = set(noms), forcer

    def actives(self) -> list[Tache]:
        return [t for t in self.taches.values()
                if (self.seulement is None or t.nom in self.seulement)
                and (t.active or (self.forcer and t.possible))]

    def _intervalle(self, t: Tache) -> float:
        return t.intervalle_s if t.intervalle_s > 0 else t.secours_s

    # -- cycle de vie
    def demarrer(self) -> None:
        """Inscrit les tâches actives et lance leurs fils. Sans effet si l'exécuteur tourne déjà."""
        if self._demarre:
            return
        self._arret.clear()
        self._demarre = True
        actives = self.actives()
        try:
            self.inscrire()
        except SQLAlchemyError:
            log.exception("Tâches de fond : inscription impossible (base injoignable ?)")
        for t in actives:
            fil = threading.Thread(target=self._boucle, args=(t,), name=f"tache-{t.nom}", daemon=True)
            self._fils[t.nom] = fil
            fil.start()
        log.info("Tâches de fond démarrées dans %s : %s", self.instance, ", ".join(t.nom for t in actives) or "aucune")

    def arreter(self, delai_s: float | None = None) -> list[str]:
        """Arrêt propre : plus aucun passage ne commence ; attend la fin des passages en cours, au plus `delai_s`
        secondes en tout (KERYX_TACHES_ARRET_S par défaut). Renvoie les tâches encore en cours à l'échéance : leur
        bail n'est pas rendu, il expirera."""
        self._arret.set()
        with self._verrou:
            for p in self._passages.values():
                p.arret.set()
        for t in self.taches.values():
            if t.reveil is not None:
                t.reveil.set()
        fin = time.monotonic() + (self.arret_s if delai_s is None else delai_s)
        for fil in list(self._fils.values()):
            fil.join(max(0.0, fin - time.monotonic()))
        restantes = sorted(nom for nom, fil in self._fils.items() if fil.is_alive())
        etait_demarre, self._demarre, self._fils = self._demarre, False, {}
        self._fin_gardien.set()
        if restantes:
            log.warning("Arrêt : tâche(s) encore en cours après %s s, bail laissé jusqu'à son échéance : %s",
                        self.arret_s if delai_s is None else delai_s, ", ".join(restantes))
        elif etait_demarre:
            log.info("Tâches de fond arrêtées dans %s : passages terminés, baux rendus.", self.instance)
        return restantes

    def inscrire(self) -> None:
        """Crée la ligne de chaque tâche active et date son inscription : une tâche qui ne passe jamais se voit."""
        now = utcnow()
        with self.SessionLocal() as db:
            for t in self.actives():
                fait = db.execute(update(TacheFond).where(TacheFond.nom == t.nom).values(inscrite_at=now)
                                  .execution_options(synchronize_session=False)).rowcount
                if not fait:
                    try:
                        with db.begin_nested():
                            db.add(TacheFond(nom=t.nom, inscrite_at=now))
                            db.flush()
                    except IntegrityError:
                        pass                      # inscrite au même instant par un autre processus
            db.commit()

    # -- baux tenus
    def _assurer_gardien(self) -> None:
        with self._verrou:
            gardien = self._gardien
            if gardien is not None and gardien.is_alive() and not self._fin_gardien.is_set():
                return
        if gardien is not None:
            gardien.join(1)                   # un gardien arrêté (arrêt de l'exécuteur) finit avant d'être remplacé
        with self._verrou:
            if self._gardien is None or not self._gardien.is_alive():
                self._fin_gardien.clear()
                self._gardien = threading.Thread(target=self._garder, name="taches-baux", daemon=True)
                self._gardien.start()

    def _garder(self) -> None:
        """Renouvelle les baux tenus, au tiers de leur durée. S'arrête quand il n'y a plus rien à tenir."""
        while not self._fin_gardien.wait(self.bail_s / 3):
            with self._verrou:
                baux = dict(self._baux)
                if not baux and not self._demarre:
                    self._gardien = None
                    return
            for nom, jeton in baux.items():
                avant = time.monotonic()
                try:
                    if renouveler(self.SessionLocal, nom, jeton, self.bail_s):
                        with self._verrou:
                            if self._baux.get(nom) == jeton:
                                self._echeances[nom] = avant + self.bail_s
                    else:
                        self._bail_perdu(nom, jeton, "repris par un autre processus")
                except SQLAlchemyError:
                    log.exception("Tâche de fond %s : bail non renouvelé", nom)
                    with self._verrou:
                        echeance = self._echeances.get(nom)
                    if echeance is not None and time.monotonic() >= echeance:
                        self._bail_perdu(nom, jeton, "non renouvelé avant son échéance")

    def _bail_perdu(self, nom: str, jeton: str, motif: str) -> None:
        """Le bail n'est plus à cette exécution : une autre peut commencer. Le passage en cours en est averti par son
        signal d'arrêt, qu'il consulte entre deux unités de travail, et sera inscrit en erreur."""
        log.error("Tâche de fond %s : bail perdu pendant le passage (%s). Le passage est averti et s'arrête à sa "
                  "prochaine unité de travail.", nom, motif)
        with self._verrou:
            if self._baux.get(nom) != jeton:
                return
            del self._baux[nom]
            self._echeances.pop(nom, None)
            p = self._passages.get(nom)
        if p is not None:
            p.bail_perdu = True
            p.arret.set()

    # -- passages
    def passe(self, t: Tache) -> tuple[str, Passage | None]:
        """Un passage de la tâche sous son bail. Renvoie « faite », « erreur » ou « occupee » (bail tenu ailleurs :
        rien n'est exécuté), et le passage quand la fonction a été appelée."""
        avant = time.monotonic()
        try:
            jeton = prendre(self.SessionLocal, t.nom, self.instance, self.bail_s)
        except SQLAlchemyError:
            log.exception("Tâche de fond %s : bail non demandé (base injoignable ?)", t.nom)
            return "erreur", None
        if jeton is None:
            return "occupee", None
        # Signal propre au passage : posé à l'arrêt du processus et à la perte de ce bail.
        p = Passage(threading.Event())
        with self._verrou:
            self._baux[t.nom] = jeton
            self._echeances[t.nom] = avant + self.bail_s
            self._passages[t.nom] = p
        if self._arret.is_set():
            p.arret.set()
        self._assurer_gardien()
        debut = time.monotonic()
        try:
            t.fonction(p)
        except Exception as exc:  # noqa: BLE001 - une tâche en erreur ne doit arrêter ni son fil ni les autres
            log.exception("Tâche de fond %s", t.nom)
            p.erreur = p.erreur or type(exc).__name__
        finally:
            with self._verrou:
                self._baux.pop(t.nom, None)
                self._echeances.pop(t.nom, None)
                self._passages.pop(t.nom, None)
            if p.bail_perdu:
                p.erreur = p.erreur or "BailPerdu"
            try:
                rendre(self.SessionLocal, t.nom, jeton, int((time.monotonic() - debut) * 1000), p.erreur)
            except SQLAlchemyError:
                log.exception("Tâche de fond %s : bail non rendu, il expirera", t.nom)
        return ("erreur" if p.erreur else "faite"), p

    def une_fois(self) -> dict[str, str]:
        """Un passage de chaque tâche active, l'une après l'autre (`keryx worker --une-fois`)."""
        self._arret.clear()
        bilan = {}
        for t in self.actives():
            if self._arret.is_set():
                break
            if t.reveil is not None:
                t.reveil.clear()
            bilan[t.nom] = self.passe(t)[0]
        self._fin_gardien.set()
        return bilan

    @contextlib.contextmanager
    def exclusif(self, nom: str, attente_s: float = 30.0):
        """Tient le bail d'une tâche le temps d'une action faite hors de son fil (bouton de l'Admin, commande en
        ligne) : elle ne croise jamais un passage de la tâche. Lève Occupee si le bail n'est pas obtenu à temps."""
        fin = time.monotonic() + attente_s
        while True:
            jeton = prendre(self.SessionLocal, nom, self.instance, self.bail_s)
            if jeton is not None or time.monotonic() >= fin:
                break
            time.sleep(0.2)
        if jeton is None:
            raise Occupee(nom)
        with self._verrou:
            self._baux[nom] = jeton
            self._echeances[nom] = time.monotonic() + self.bail_s
        self._assurer_gardien()
        debut, erreur = time.monotonic(), None
        try:
            yield
        except Exception as exc:
            erreur = type(exc).__name__
            raise
        finally:
            with self._verrou:
                self._baux.pop(nom, None)
                self._echeances.pop(nom, None)
                oisif = not self._baux and not self._demarre
                if oisif:
                    self._fin_gardien.set()
            rendre(self.SessionLocal, nom, jeton, int((time.monotonic() - debut) * 1000), erreur)
            if oisif:                         # commande en ligne : aucun fil ne reste après l'action
                gardien = self._gardien
                if gardien is not None and gardien is not threading.current_thread():
                    gardien.join(2)

    def _sonder(self, t: Tache):
        try:
            return t.sonde()
        except Exception:  # noqa: BLE001 - une sonde en panne ne réveille pas : l'intervalle reste garanti
            log.debug("Sonde de la tâche %s en échec", t.nom, exc_info=True)
            return self._reperes.get(t.nom)

    def _attendre(self, t: Tache, duree: float | None, ferme: bool) -> None:
        """Attend le passage suivant : l'intervalle (ou `duree`), abrégé par l'arrêt, par le réveil de la tâche ou
        par un changement de sa sonde, sauf attente ferme."""
        fin = time.monotonic() + (duree if duree else self._intervalle(t))
        sonde_at = time.monotonic() + self.SONDE_S
        while not self._arret.is_set():
            reste = fin - time.monotonic()
            if reste <= 0:
                return
            pas = min(self.PAS_S, reste)
            if ferme or t.reveil is None:
                self._arret.wait(pas)
            elif t.reveil.wait(pas):
                return
            if not ferme and t.sonde is not None and time.monotonic() >= sonde_at:
                sonde_at = time.monotonic() + self.SONDE_S
                if self._sonder(t) != self._reperes.get(t.nom):
                    return

    def _boucle(self, t: Tache) -> None:
        attente, ferme = None, False
        if t.sonde is not None:
            self._reperes[t.nom] = self._sonder(t)
        while not self._arret.is_set():
            self._attendre(t, attente, ferme)
            if self._arret.is_set():
                return
            if t.reveil is not None:
                t.reveil.clear()
            if t.sonde is not None:
                self._reperes[t.nom] = self._sonder(t)
            _etat, p = self.passe(t)
            attente, ferme = (p.attente, p.ferme) if p is not None else (None, False)


# ---------------------------------------------------------------------------------------------- état
def etat(db, settings: Settings, executeur: Executeur) -> dict:
    """État des tâches de fond pour « État du système », lu dans la base : il vaut quel que soit le processus qui
    les exécute. `en_retard` : tâche active sans passage commencé depuis trois intervalles (worker arrêté, fil bloqué)."""
    mode = mode_taches(settings)
    lignes = {ligne.nom: ligne for ligne in db.scalars(select(TacheFond))}
    now = utcnow()
    liste, retards = [], []
    for t in executeur.taches.values():
        ligne = lignes.get(t.nom)
        en_cours = bool(ligne and ligne.jeton and ligne.bail_expire_at and as_utc(ligne.bail_expire_at) >= now)
        retard = False
        if t.active and mode != "aucune":
            repere = max((d for d in (as_utc(ligne.dernier_debut_at), as_utc(ligne.inscrite_at)) if d),
                         default=None) if ligne else None
            retard = repere is None or (now - repere).total_seconds() > 3 * t.intervalle_s + MARGE_RETARD_S
        if retard:
            retards.append(t.nom)
        erreur_at = as_utc(ligne.derniere_erreur_at) if ligne else None
        succes_at = as_utc(ligne.dernier_succes_at) if ligne else None
        liste.append({
            "nom": t.nom, "active": t.active, "intervalle_s": t.intervalle_s, "variable": t.variable,
            "en_cours": en_cours, "en_retard": retard,
            # Le dernier passage a échoué : l'erreur est plus récente que le dernier succès.
            "en_echec": bool(erreur_at and (succes_at is None or erreur_at > succes_at)),
            "detenteur": ligne.detenteur if en_cours else None,
            "bail_expire_at": rfc3339(ligne.bail_expire_at) if en_cours else None,
            "dernier_detenteur": ligne.dernier_detenteur if ligne else None,
            "dernier_debut_at": rfc3339(ligne.dernier_debut_at) if ligne else None,
            "dernier_fin_at": rfc3339(ligne.dernier_fin_at) if ligne else None,
            "dernier_succes_at": rfc3339(succes_at),
            "duree_ms": ligne.duree_ms if ligne else None,
            "executions": ligne.executions if ligne else 0,
            "echecs": ligne.echecs if ligne else 0,
            "reprises": ligne.reprises if ligne else 0,
            "derniere_erreur": ligne.derniere_erreur if ligne else None,
            "derniere_erreur_at": rfc3339(erreur_at),
        })
    return {"mode": mode, "processus": executeur.instance, "ici": executeur._demarre, "en_retard": retards,
            "liste": liste}


# ---------------------------------------------------------------------------------------------- demandes de l'API
def demander(SessionLocal, type_: str, params: dict, par: str) -> str:
    """Mode worker : l'API inscrit une action que le worker fera à sa place. Renvoie l'identifiant de la demande."""
    with SessionLocal() as db:
        d = TacheDemande(type=type_[:40], params=params, statut="en_attente", demandee_par=par[:120])
        db.add(d)
        db.commit()
        return d.id


def attendre_resultat(SessionLocal, demande_id: str, delai_s: float, prise_s: float | None = None,
                      pas_s: float = 0.2) -> dict | None:
    """Attend le résultat d'une demande. None : le worker ne l'a pas prise dans `prise_s` secondes (elle est alors
    abandonnée : il ne la fera pas plus tard), ne l'a pas finie dans `delai_s` secondes, ou sa fonction a échoué."""
    debut = time.monotonic()
    prise_s = DEMANDE_PRISE_S if prise_s is None else prise_s
    while True:
        with SessionLocal() as db:
            d = db.get(TacheDemande, demande_id)
            statut, resultat = (d.statut, d.resultat) if d is not None else ("perimee", None)
            db.rollback()
        if statut == "fait":
            return resultat or {}
        if statut in ("echec", "perimee"):
            return None
        ecoule = time.monotonic() - debut
        if statut == "en_attente" and ecoule >= prise_s:
            with SessionLocal() as db:
                abandon = db.execute(update(TacheDemande)
                                     .where(TacheDemande.id == demande_id, TacheDemande.statut == "en_attente")
                                     .values(statut="perimee", finished_at=utcnow())
                                     .execution_options(synchronize_session=False)).rowcount
                db.commit()
            if abandon:
                return None
            continue                                  # prise à l'instant par le worker : on attend son résultat
        if ecoule >= delai_s:
            return None
        time.sleep(pas_s)


def traiter_demandes(SessionLocal, fonctions: dict[str, Callable[[dict], dict]], arret: threading.Event) -> int:
    """Worker : fait les actions demandées par l'API, dans l'ordre. Prise atomique de chaque demande ; une demande
    trop ancienne n'est pas faite (l'utilisateur a déjà reçu sa réponse). Renvoie le nombre de demandes faites."""
    now = utcnow()
    with SessionLocal() as db:
        db.execute(update(TacheDemande)
                   .where(TacheDemande.statut == "en_attente",
                          TacheDemande.created_at < now - timedelta(seconds=DEMANDE_PEREMPTION_S))
                   .values(statut="perimee", finished_at=now).execution_options(synchronize_session=False))
        db.execute(delete(TacheDemande).where(TacheDemande.created_at < now - DEMANDE_CONSERVATION)
                   .execution_options(synchronize_session=False))
        ids = db.scalars(select(TacheDemande.id).where(TacheDemande.statut == "en_attente")
                         .order_by(TacheDemande.created_at, TacheDemande.id)).all()
        db.commit()
    faites = 0
    for demande_id in ids:
        if arret.is_set():
            break
        with SessionLocal() as db:
            prise = db.execute(update(TacheDemande)
                               .where(TacheDemande.id == demande_id, TacheDemande.statut == "en_attente")
                               .values(statut="en_cours").execution_options(synchronize_session=False)).rowcount
            d = db.get(TacheDemande, demande_id, populate_existing=True) if prise else None
            type_, params = (d.type, dict(d.params or {})) if d is not None else (None, {})
            db.commit()
        if not prise:
            continue
        try:
            resultat, statut = fonctions[type_](params), "fait"
        except Exception as exc:  # noqa: BLE001 - une demande en erreur ne bloque pas les suivantes
            log.exception("Demande de l'API %s (%s)", demande_id, type_)
            resultat, statut = {"erreur": type(exc).__name__}, "echec"
        with SessionLocal() as db:
            db.execute(update(TacheDemande).where(TacheDemande.id == demande_id)
                       .values(statut=statut, resultat=resultat, finished_at=utcnow())
                       .execution_options(synchronize_session=False))
            db.commit()
        faites += 1
    return faites


# ---------------------------------------------------------------------------------------------- registre
def registre(settings: Settings, app=None, SessionLocal=None, box=None, exportateur=None,
             sorties: dict[str, Callable[[dict], dict]] | None = None) -> list[Tache]:
    """Toutes les tâches de fond de Keryx, déclarées une fois. Les réglages sont ceux de l'application construite
    (un portail a déjà coupé l'astreinte, le parc et les seuils). Sans `app` : noms et intervalles seulement, pour
    lire l'état (`keryx worker --etat`)."""
    from . import (analyse_llm, astreinte, controle_audit, notify, reglages, routes_parc, serveurs, synchro, wazuh_findings,
                   wazuh_rattrapage)

    worker = mode_taches(settings) == "worker"
    portail, console = settings.mode == "portail", settings.mode == "console"

    def analyser(p: Passage) -> None:
        # Vide la file, une analyse à la fois. Serveur du modèle injoignable : l'analyse est déjà remise en file,
        # le passage suivant attend un peu plus au lieu de tout passer en erreur.
        try:
            while not p.arret.is_set() and analyse_llm.traiter_suivante(SessionLocal, settings) is not None:
                pass
        except analyse_llm.ModeleInjoignable as exc:
            log.warning("%s : nouvel essai dans %s s", exc, analyse_llm.PAUSE_INJOIGNABLE_S)
            p.attente, p.erreur = analyse_llm.PAUSE_INJOIGNABLE_S, "ModeleInjoignable"

    def exporter(p: Passage) -> None:
        recul = exportateur.passe()
        if recul:      # l'échec est déjà compté, daté et journalisé par l'exportateur
            p.attente, p.ferme, p.erreur = recul, True, "EnvoiSyslogRefuse"

    return [
        # Mode worker : l'API n'envoie rien après une requête, le worker relève la boîte d'envoi.
        Tache(ENVOI, lambda p: notify.envoyer_en_attente(SessionLocal, settings, p.arret), settings.notify_envoi_s,
              "KERYX_NOTIFY_ENVOI_S", possible=worker and not portail),
        Tache(RELANCE, lambda p: notify.retry_failed(SessionLocal, settings), settings.notify_retry_interval_s,
              "KERYX_NOTIFY_RETRY_S"),
        Tache(ASTREINTE, lambda p: astreinte.tick(SessionLocal, settings), settings.astreinte_tick_s,
              "KERYX_ASTREINTE_TICK_S"),
        Tache(SEUILS, lambda p: reglages.balayer(SessionLocal), settings.reglages_seuil_s, "KERYX_REGLAGES_SEUIL_S"),
        # Un relevé peut faire reconnaître l'agent d'une alerte « à attribuer » (ADR-0056).
        Tache(PARC, lambda p: (routes_parc.poll_all(SessionLocal, settings, box), serveurs.reprendre(SessionLocal, settings)), settings.wazuh_agents_poll_s,
              "KERYX_WAZUH_AGENTS_POLL_S"),
        # Alertes de Wazuh 5 : Keryx les lit dans l'indexeur de chaque client qui l'a activé (ADR-0047). Jamais sur un
        # portail, qui ne reçoit pas d'alerte et n'ouvre pas de connexion vers les Wazuh des clients.
        Tache(FINDINGS, lambda p: wazuh_findings.relever_tous(SessionLocal, settings, box, p.arret),
              settings.wazuh5_poll_s, "KERYX_WAZUH5_POLL_S", possible=not portail),
        # Rattrapage des alertes de Wazuh 4.x (ADR-0049) : même moteur, sur wazuh-alerts-*, pour les alertes que l'envoi
        # par le manager n'a pas apportées. Jamais sur un portail.
        Tache(RATTRAPAGE, lambda p: wazuh_rattrapage.relever_tous(SessionLocal, settings, box, p.arret),
              settings.rattrapage_poll_s, "KERYX_RATTRAPAGE_W4_POLL_S", possible=not portail),
        Tache(ANALYSE, analyser, settings.llm_poll_s, "KERYX_LLM_POLL_S", possible=settings.llm_actif and not portail),
        # Console : au plus tard à l'intervalle, aussitôt après un changement de la projection d'un client (réveil
        # dans ce processus, tête de la file d'envoi pour un changement validé par un autre processus).
        Tache(SYNCHRO, lambda p: synchro.cycle(app, SessionLocal, settings, box, p.arret), settings.sync_interval_s,
              "KERYX_SYNC_INTERVAL_S", possible=console,
              reveil=getattr(getattr(app, "state", None), "reveil_synchro", None),
              sonde=(lambda: synchro.tete_file(SessionLocal)) if SessionLocal is not None else None),
        Tache(EXPORT, exporter, settings.syslog_poll_s, "KERYX_SYSLOG_POLL_S", possible=bool(settings.syslog_host),
              reveil=getattr(exportateur, "reveil", None)),
        # Contrôle du journal d'audit (ADR-0007, complément du 23/12/2026) : la tâche lit elle-même son échéance en
        # base ; le registre la réveille toutes les cinq minutes au plus, pour qu'un redémarrage ne repousse rien.
        Tache(CONTROLE, lambda p: controle_audit.tache_controle_journal(SessionLocal, settings),
              min(settings.audit_controle_s, 300) if settings.audit_controle_s > 0 else 0, "KERYX_AUDIT_CONTROLE_S",
              possible=not portail),
        # Mode worker : actions que l'API confie au worker (synchronisation immédiate, messages d'essai).
        Tache(DEMANDES, lambda p: traiter_demandes(SessionLocal, sorties or {}, p.arret), DEMANDES_S,
              possible=worker and not portail),
    ]
