"""Exportateur à curseur du journal d'audit vers un récepteur syslog (RFC 5424).

Principe (ADR-0007, complément du 23/12/2026 ; constats C1 à C3 de l'audit de la 0.16.0) : l'envoi ne se fait
plus au fil de l'écriture. Une tâche relit la table du journal après le dernier numéro exporté (curseur gardé en
base, table `audit_export`), envoie les entrées dans l'ordre et n'avance le curseur qu'après un envoi accepté.

- Tous les écrivains sont couverts : API, ligne de commande, tâches de fond, synchronisation, et le journal
  rapatrié des portails (table `audit_portails`, un curseur par portail et par installation).
- Une panne du récepteur ou du réseau ne fait que retarder l'export : les entrées restent en base et partent au
  retour du service. Le retard, le dernier succès et la dernière erreur se lisent dans « État du système ».
- Ordre : `audit.record` garde le verrou du journal jusqu'à la fin de sa transaction ; l'entrée n+1 ne peut donc
  pas être validée avant l'entrée n, et lire `seq > curseur` ne saute jamais une entrée en cours d'écriture.
- Sémantique : au moins une fois, dans la limite de ce que syslog permet. Syslog n'accuse pas réception au niveau
  applicatif (RFC 5424 §8.5), même sur TCP ou TLS : une entrée remise au réseau a pu rester dans un tampon et se
  perdre si le récepteur s'arrête. Un second curseur, « confirmé », est donc gardé en base à côté du curseur d'envoi
  (`audit_export.seq_confirme`) : une entrée n'est tenue pour reçue que si elle a été remise depuis plus de
  `KERYX_SYSLOG_REJEU_S` secondes sans coupure ET si plus de `KERYX_SYSLOG_REJEU` entrées l'ont suivie. Après
  toute coupure, et au démarrage du processus qui exporte, l'envoi repart du curseur confirmé : tout ce qui n'était
  pas confirmé est renvoyé, sans plafond. Le récepteur écarte les doublons sur le couple (numéro, sceau). Limite :
  un récepteur qui garde plus de `KERYX_SYSLOG_REJEU` entrées non lues pendant plus de `KERYX_SYSLOG_REJEU_S`
  secondes, puis les perd, n'est pas rattrapé ; seul un protocole à accusé de réception (RELP) l'éviterait.

Transports : `udp` (RFC 5426, livraison non garantie, valeur par défaut pour la compatibilité), `tcp` (RFC 6587,
en clair) et `tls` (RFC 5425 : TLS 1.2 au minimum, certificat du récepteur vérifié, nom d'hôte compris).
Détails : masqués par défaut, complets seulement en TLS (ADR-0041 décision 1 ; PDIS IV.3.9.k).
[PDIS IV.3.9.c ; ISO/IEC 27002:2022 8.15 ; OWASP ASVS 5.0 16.3.4, 16.4.3]
"""
from __future__ import annotations

import logging
import os
import select as _select
import socket
import ssl
import threading
import time
from collections import deque
from datetime import datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from . import audit, barriere, portee
from .config import Settings
from .ids import as_utc, rfc3339, utcnow
from .models import AuditEntry, AuditExport, AuditPortail, Tenant

log = logging.getLogger("keryx.audit")

TRANSPORTS = ("udp", "tcp", "tls")
DETAILS = ("masques", "complets")
CADRAGES = ("octets", "lf")
CIBLE_CONSOLE = "console"


class ReglageExportRefuse(ValueError):
    """Réglage de l'export syslog refusé au démarrage."""


def verifier_reglage(settings: Settings) -> None:
    """Contrôle les réglages de l'export au démarrage, avant tout envoi. Lève ReglageExportRefuse."""
    if settings.syslog_transport not in TRANSPORTS:
        raise ReglageExportRefuse(
            f"KERYX_SYSLOG_TRANSPORT={settings.syslog_transport!r} : valeurs admises udp, tcp, tls.")
    if settings.syslog_details not in DETAILS:
        raise ReglageExportRefuse(
            f"KERYX_SYSLOG_DETAILS={settings.syslog_details!r} : valeurs admises masques, complets.")
    if settings.syslog_cadrage not in CADRAGES:
        raise ReglageExportRefuse(
            f"KERYX_SYSLOG_CADRAGE={settings.syslog_cadrage!r} : valeurs admises octets, lf.")
    if not settings.syslog_host:
        return
    if not 1 <= settings.syslog_port <= 65535:
        raise ReglageExportRefuse(f"KERYX_SYSLOG_PORT={settings.syslog_port} : port entre 1 et 65535.")
    if settings.syslog_details == "complets" and settings.syslog_transport != "tls":
        # ADR-0041 décision 1 [PDIS IV.3.9.k] : le contenu des tickets ne sort jamais en clair.
        raise ReglageExportRefuse(
            "KERYX_SYSLOG_DETAILS=complets n'est admis qu'avec KERYX_SYSLOG_TRANSPORT=tls : les détails du journal "
            f"d'audit contiennent du contenu de tickets et ne partent pas en clair (transport réglé : "
            f"{settings.syslog_transport}). Passer en tls, ou revenir à KERYX_SYSLOG_DETAILS=masques (valeur par "
            "défaut : numéro, acteur, action, objet, sceau et hash SHA-256 des détails).")
    if settings.syslog_ca:
        if settings.syslog_transport != "tls":
            raise ReglageExportRefuse("KERYX_SYSLOG_CA ne sert qu'avec KERYX_SYSLOG_TRANSPORT=tls.")
        if not os.path.isfile(settings.syslog_ca):
            raise ReglageExportRefuse(f"KERYX_SYSLOG_CA : fichier d'autorités introuvable ({settings.syslog_ca}).")


def _destination(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


# ---------------------------------------------------------------------------------------------- transports
class TransportUdp:
    """Un datagramme par entrée (RFC 5426). Ni livraison ni ordre garantis (RFC 5426 §4.1, §4.4, §5.4).

    - Résolution IPv4 et IPv6 (getaddrinfo), gardée en mémoire : une adresse littérale n'interroge jamais de
      résolveur ; un nom est résolu au plus une fois par minute.
    - Une seule socket, connectée et non bloquante, réutilisée. Connectée : le noyau rapporte alors à l'envoi
      suivant un refus de la destination (ICMP « port inaccessible »), qu'une socket neuve par envoi ne verrait
      jamais. Tampon plein : une erreur, donc un nouvel essai au cycle suivant, jamais un fil bloqué.
    """

    PROTOCOLE = "udp"
    TTL_RESOLUTION_S = 60.0     # durée de vie d'une résolution réussie
    TTL_ECHEC_S = 30.0          # délai avant un nouvel essai de résolution après un échec

    def __init__(self, host: str, port: int) -> None:
        self.host, self.port = host, int(port)
        self._adresses: list[tuple] = []           # [(famille, adresse de socket)] de la dernière résolution réussie
        self._expire = 0.0
        self._erreur_resolution: OSError | None = None
        self._prise: socket.socket | None = None
        self._cible: tuple | None = None

    def _resoudre(self) -> list[tuple]:
        if time.monotonic() < self._expire:
            if self._adresses:
                return self._adresses
            raise self._erreur_resolution or OSError("résolution de nom en échec")
        try:
            infos = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_DGRAM)
            trouvees = list(dict.fromkeys((famille, adresse) for famille, _t, _p, _n, adresse in infos))
            if not trouvees:
                raise OSError("aucune adresse pour ce nom")
        except OSError as exc:
            self._expire = time.monotonic() + self.TTL_ECHEC_S
            self._erreur_resolution = exc
            if self._adresses:
                return self._adresses   # le résolveur ne répond plus : la dernière adresse connue reste employée
            raise
        self._adresses, self._erreur_resolution = trouvees, None
        self._expire = time.monotonic() + self.TTL_RESOLUTION_S
        return trouvees

    def fermer(self) -> None:
        if self._prise is not None:
            try:
                self._prise.close()
            except OSError:
                pass
        self._prise = self._cible = None

    def _ouvrir(self, adresses: list[tuple]) -> socket.socket:
        if self._prise is not None and self._cible in adresses:
            return self._prise
        self.fermer()
        erreur: OSError = OSError("aucune adresse joignable")
        for famille, adresse in adresses:
            prise = None
            try:
                prise = socket.socket(famille, socket.SOCK_DGRAM)
                prise.setblocking(False)
                prise.connect(adresse)      # UDP : aucun paquet émis, fixe la destination et la route
            except OSError as exc:
                erreur = exc
                if prise is not None:
                    prise.close()
                continue
            self._prise, self._cible = prise, (famille, adresse)
            return prise
        raise erreur

    def coupee(self) -> bool:
        return False

    def emettre(self, donnees: bytes) -> None:
        adresses = self._resoudre()
        try:
            self._ouvrir(adresses).send(donnees)
        except OSError:
            # Un refus (ICMP) concerne un datagramme précédent : la reprise le renvoie (voir Exportateur).
            self.fermer()
            raise


class TransportFlux:
    """Connexion gardée ouverte, en TCP (RFC 6587) ou en TLS (RFC 5425).

    TLS : version 1.2 au minimum, certificat du récepteur vérifié contre les autorités du système ou le fichier
    `ca`, nom d'hôte (ou adresse) contrôlé contre le certificat (RFC 5425 §4.2.1, §5.2). Aucune option ne
    désactive cette vérification.
    Cadrage : `octets` (longueur, espace, message : RFC 5425 §4.3, RFC 6587 §3.4.1) ou `lf` (fin de ligne,
    RFC 6587 §3.4.2, TCP seulement ; sûr ici, les retours à la ligne étant neutralisés dans chaque entrée).
    """

    def __init__(self, host: str, port: int, tls: bool, ca: str | None = None, cadrage: str = "octets",
                 delai_s: float = 5.0) -> None:
        self.host, self.port, self.delai_s = host, int(port), delai_s
        self.PROTOCOLE = "tls" if tls else "tcp"
        self.cadrage = "octets" if tls else cadrage     # RFC 5425 §4.3 n'admet que le compte d'octets
        self._contexte: ssl.SSLContext | None = None
        if tls:
            ctx = ssl.create_default_context(cafile=ca or None)     # vérification et nom d'hôte : actifs par défaut
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self._contexte = ctx
        self._prise: socket.socket | None = None

    def fermer(self) -> None:
        if self._prise is not None:
            try:
                self._prise.close()
            except OSError:
                pass
        self._prise = None

    def _connecter(self) -> socket.socket:
        prise = socket.create_connection((self.host, self.port), timeout=self.delai_s)   # IPv4 et IPv6
        try:
            prise.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            if self._contexte is not None:
                prise = self._contexte.wrap_socket(prise, server_hostname=self.host)
            prise.settimeout(self.delai_s)
        except BaseException:
            prise.close()
            raise
        self._prise = prise
        return prise

    def coupee(self) -> bool:
        """Vrai si une connexion était ouverte et que le récepteur l'a fermée depuis (elle est alors refermée ici).
        Un récepteur syslog n'écrit jamais : une connexion lisible est une connexion fermée, ou un message TLS
        de service (ticket de session), ignoré."""
        prise = self._prise
        if prise is None:
            return False
        try:
            lisible, _, _ = _select.select([prise], [], [], 0)
            if not lisible:
                return False
            prise.settimeout(0.05)
            try:
                recu = prise.recv(1)
            except TimeoutError:
                return False
            finally:
                prise.settimeout(self.delai_s)
            if recu:
                return False
        except (OSError, ValueError):
            pass
        self.fermer()
        return True

    def emettre(self, donnees: bytes) -> None:
        cadre = donnees + b"\n" if self.cadrage == "lf" else b"%d " % len(donnees) + donnees
        try:
            (self._prise or self._connecter()).sendall(cadre)
        except OSError:
            self.fermer()
            raise


def _transport(settings: Settings):
    if settings.syslog_transport == "udp":
        return TransportUdp(settings.syslog_host, settings.syslog_port)
    return TransportFlux(settings.syslog_host, settings.syslog_port, settings.syslog_transport == "tls",
                         settings.syslog_ca, settings.syslog_cadrage)


# ---------------------------------------------------------------------------------------------- exportateur
class Exportateur:
    """Relit le journal après le curseur, envoie, avance le curseur. Un seul cycle à la fois par processus ; entre
    processus, la ligne du curseur est verrouillée sous PostgreSQL (FOR UPDATE SKIP LOCKED : un second exportateur
    passe son tour, les écritures du journal ne sont jamais bloquées). Sous SQLite, la base n'est pas tenue pendant
    l'envoi : deux processus exportateurs donneraient des doublons, jamais de trou."""

    LOT = 200            # entrées lues et envoyées par transaction
    RETARD_S = 300       # « en retard » : une entrée attend son export depuis plus longtemps
    JOURNAL_S = 60.0     # au plus un message d'échec par minute au journal applicatif
    RECUL_MIN_S = 1.0    # attente après un échec, doublée à chaque échec de suite
    RECUL_MAX_S = 60.0

    def __init__(self, settings: Settings, SessionLocal) -> None:
        verifier_reglage(settings)
        self.SessionLocal = SessionLocal
        self.settings = settings
        self.hostname = settings.hostname
        self.masquer = settings.syslog_details != "complets"
        self.details = settings.syslog_details
        self.poll_s = max(0, int(settings.syslog_poll_s))
        self.max_octets = min(max(int(settings.syslog_max_octets), audit.SYSLOG_MIN_OCTETS), audit.SYSLOG_MAX_UDP)
        try:
            self.transport = _transport(settings)
        except (OSError, ValueError) as exc:   # fichier d'autorités illisible ou sans certificat
            raise ReglageExportRefuse(f"KERYX_SYSLOG_CA : fichier d'autorités inutilisable ({exc}).") from None
        self.destination = _destination(settings.syslog_host, settings.syslog_port)
        self._cycle = threading.Lock()             # un cycle à la fois ; protège le transport
        self._verrou = threading.Lock()            # compteurs en mémoire
        self._reveil = threading.Event()
        self.reveil = self._reveil                 # réveil de la tâche « export-audit » du registre (keryx/taches.py)
        self.pilote = False                        # vrai quand le registre des tâches fait les passages dans ce processus
        self._recul, self._releve = 0.0, 0.0       # attente après un échec ; dernière relève du journal des portails
        self._arret = threading.Event()
        self._fil: threading.Thread | None = None
        # Curseur confirmé : retard gardé sur le curseur d'envoi, en entrées et en secondes.
        self.rejeu = max(0, int(settings.syslog_rejeu))
        self.rejeu_s = max(0.0, float(settings.syslog_rejeu_s))
        self._envoyes: deque = deque()                      # (instant, cible, dernier numéro) de chaque lot récent
        self._murs: dict[str, int] = {}                     # cible : dernier numéro remis depuis plus de rejeu_s
        self._connues: set[str] = set()                     # cibles relues depuis le démarrage ou la dernière coupure
        self._coupure = True                                # les journaux des portails sont à relire (démarrage, coupure)
        self._reprise: dict[str, int] = {}                  # cible : premier numéro à renvoyer après une coupure
        self._envois = self._tronquees = self._echecs = self._echecs_non_journalises = 0
        self._en_echec = False
        self._journal_at: float | None = None

    # -- tâche de fond
    def demarrer(self) -> None:
        if self._fil is None and self.poll_s > 0:
            self._fil = threading.Thread(target=self._boucle, name="export-audit", daemon=True)
            self._fil.start()

    def arreter(self) -> None:
        self._arret.set()
        self._reveil.set()
        if self._fil is not None:
            self._fil.join(timeout=10)
            self._fil = None
        with self._cycle:
            self.transport.fermer()

    def reveiller(self) -> None:
        """Appelé par l'API après un commit qui a écrit au journal : l'export n'attend pas la relève suivante."""
        self._reveil.set()

    def passe(self) -> float:
        """Un passage : un cycle d'export. Renvoie l'attente à respecter avant le suivant : zéro en marche normale,
        le recul après un échec (doublé à chaque échec de suite, borné). Appelé par la tâche « export-audit » du
        registre (keryx/taches.py) et par la boucle autonome ci-dessous."""
        self.pilote = True
        # Le journal des portails n'arrive que par la synchronisation : relevé à l'intervalle, pas à chaque réveil.
        portails = time.monotonic() - self._releve >= self.poll_s
        try:
            ok = self.cycle(portails=portails)
        except Exception:
            log.exception("Export syslog de l'audit log")
            ok = False
        if portails:
            self._releve = time.monotonic()
        self._recul = 0.0 if ok else min(self.RECUL_MAX_S, max(self.RECUL_MIN_S, self._recul * 2))
        return self._recul

    def _boucle(self) -> None:
        recul = 0.0
        while not self._arret.is_set():
            if recul:
                self._arret.wait(recul)             # après un échec, les réveils de l'API n'abrègent pas l'attente
            else:
                self._reveil.wait(self.poll_s)
            if self._arret.is_set():
                return
            self._reveil.clear()
            recul = self.passe()

    # -- cycle
    def cycle(self, portails: bool = True) -> bool:
        """Envoie tout ce qui attend. Renvoie False si un envoi a échoué (le curseur reste alors sur la dernière
        entrée acceptée). Ne lève jamais d'erreur de réseau : l'échec est compté, daté, journalisé et gardé en base."""
        with self._cycle:
            db = portee.session_systeme(self.SessionLocal, "export de l'audit log")
            try:
                if self.transport.coupee():
                    self._noter_coupure()
                try:
                    self._exporter(db, CIBLE_CONSOLE, None, None, None)
                    if portails or self._coupure or any(c != CIBLE_CONSOLE for c in self._reprise):
                        for tenant_id, generation, cle in self._portails(db):
                            self._exporter(db, f"portail:{tenant_id}:{generation}", tenant_id, generation,
                                           f"portail:{cle}:{generation}")
                        self._coupure = False
                except OSError as exc:
                    db.rollback()
                    self._noter_coupure()
                    self._echec(db, exc)
                    return False
                self._retabli()
                return True
            finally:
                db.close()

    def _portails(self, db) -> list[tuple[str, int, str]]:
        """Journaux de portails ayant des lignes après leur curseur, ou à reprendre à leur curseur confirmé :
        (client, installation, clé du client)."""
        tetes = db.execute(select(AuditPortail.tenant_id, AuditPortail.generation, func.max(AuditPortail.seq), Tenant.key)
                           .join(Tenant, Tenant.id == AuditPortail.tenant_id)
                           .group_by(AuditPortail.tenant_id, AuditPortail.generation, Tenant.key)
                           .order_by(Tenant.key, AuditPortail.generation)).all()
        curseurs = {c: (e, k) for c, e, k in db.execute(
            select(AuditExport.cible, AuditExport.seq_exporte, AuditExport.seq_confirme))} if tetes else {}
        db.rollback()

        def attend(cible: str, tete: int) -> bool:
            exporte, confirme = curseurs.get(cible, (0, 0))
            return (tete > exporte or cible in self._reprise
                    or min(self._murs.get(cible, 0), exporte - self.rejeu) > confirme      # confirmation à inscrire
                    or (cible not in self._connues and confirme < exporte))
        return [(t, g, cle) for t, g, tete, cle in tetes if attend(f"portail:{t}:{g}", tete)]

    def _exporter(self, db, cible: str, tenant_id: str | None, generation: int | None, origine: str | None) -> None:
        postgresql = db.get_bind().dialect.name == "postgresql"
        while True:
            ligne = db.execute(select(AuditExport.seq_exporte, AuditExport.seq_confirme)
                               .where(AuditExport.cible == cible).with_for_update(skip_locked=True)).first()
            if ligne is None:
                if db.scalar(select(func.count()).select_from(AuditExport).where(AuditExport.cible == cible)):
                    db.rollback()       # un autre processus exporte cette cible : il la finira
                    return
                db.add(AuditExport(cible=cible, seq_exporte=0))
                try:
                    db.commit()
                except IntegrityError:
                    db.rollback()
                    return
                continue
            curseur, confirme = ligne
            if cible not in self._connues:
                # Première relève depuis le démarrage ou depuis une coupure : ce qui n'est pas confirmé repart.
                self._connues.add(cible)
                if confirme < curseur:
                    self._reprise[cible] = min(confirme + 1, self._reprise.get(cible, confirme + 1))
            elif (nouveau := self._confirmable(cible, curseur)) > confirme:
                db.execute(update(AuditExport).where(AuditExport.cible == cible).values(seq_confirme=nouveau))
                db.commit()
                continue
            depart = min(curseur, self._reprise.get(cible, curseur + 1) - 1)
            if origine is None:
                requete = select(AuditEntry).where(AuditEntry.seq > depart).order_by(AuditEntry.seq)
            else:
                requete = (select(AuditPortail).where(AuditPortail.tenant_id == tenant_id,
                                                      AuditPortail.generation == generation, AuditPortail.seq > depart)
                           .order_by(AuditPortail.seq))
            lot = []
            for e in db.scalars(requete.limit(self.LOT)):
                params = () if origine is None else (("origine", origine), ("verifie", "oui" if e.verifie else "non"))
                texte, tronquee = audit._ligne_syslog(e, self.hostname, "keryx", self.max_octets, self.masquer, params)
                lot.append((e.seq, texte.encode("utf-8", "backslashreplace"), tronquee))
            if not postgresql or not lot:
                db.rollback()           # SQLite : la base n'est pas tenue pendant l'envoi
            if not lot:
                self._reprise.pop(cible, None)
                return
            barriere.attendre(self.SessionLocal, self.settings, "export_syslog")
            dernier, erreur, envoyees, tronquees = curseur, None, 0, 0
            for seq, donnees, tronquee in lot:
                try:
                    self.transport.emettre(donnees)
                except OSError as exc:
                    erreur = exc
                    break
                dernier, envoyees, tronquees = max(dernier, seq), envoyees + 1, tronquees + (1 if tronquee else 0)
            if envoyees:
                self._envoyes.append((time.monotonic(), cible, lot[envoyees - 1][0]))
                # Curseur avancé seulement après remise au transport, et seulement s'il n'a pas bougé entre-temps.
                db.execute(update(AuditExport).where(AuditExport.cible == cible, AuditExport.seq_exporte == curseur)
                           .values(seq_exporte=dernier, exporte_at=utcnow()))
                with self._verrou:
                    self._envois += envoyees
                    self._tronquees += tronquees
            db.commit()
            if erreur is not None:
                raise erreur
            if lot[-1][0] > depart and len(lot) == self.LOT:
                if cible in self._reprise:
                    self._reprise[cible] = lot[-1][0] + 1
                continue
            self._reprise.pop(cible, None)
            return

    def _noter_coupure(self) -> None:
        """Après une coupure, ce qui a été remis au réseau a pu se perdre sans erreur (tampon du noyau, récepteur
        arrêté sans avoir lu, datagramme refusé) : plus rien de ce qui a été remis sur cette connexion ne sera
        confirmé, et chaque cible repartira de son curseur confirmé à sa prochaine relève."""
        self._envoyes.clear()
        self._murs.clear()
        self._connues.clear()
        self._coupure = True

    def _confirmable(self, cible: str, curseur: int) -> int:
        """Dernier numéro de la cible qui peut être tenu pour reçu : remis depuis plus de `rejeu_s` secondes sans
        coupure, et suivi de plus de `rejeu` entrées déjà remises."""
        limite = time.monotonic() - self.rejeu_s
        while self._envoyes and self._envoyes[0][0] <= limite:
            _, c, seq = self._envoyes.popleft()
            self._murs[c] = max(seq, self._murs.get(c, 0))
        return min(self._murs.get(cible, 0), curseur - self.rejeu)

    # -- état
    def _retabli(self) -> None:
        with self._verrou:
            retabli, self._en_echec = self._en_echec, False
            if retabli:
                self._journal_at = None
        if retabli:
            log.info("Export syslog de l'audit log vers %s : envoi de nouveau accepté, rattrapage fait.",
                     self.destination)

    def _echec(self, db, exc: Exception) -> None:
        texte = audit._neutralize(f"{type(exc).__name__} : {exc}")[:300]
        now = time.monotonic()
        with self._verrou:
            self._echecs += 1
            self._echecs_non_journalises += 1
            self._en_echec = True
            journaliser = self._journal_at is None or now - self._journal_at >= self.JOURNAL_S
            if journaliser:
                self._journal_at, nombre, self._echecs_non_journalises = now, self._echecs_non_journalises, 0
            total = self._echecs
        try:
            db.execute(update(AuditExport).where(AuditExport.cible == CIBLE_CONSOLE).values(
                echecs=AuditExport.echecs + 1, derniere_erreur=texte, derniere_erreur_at=utcnow()))
            db.commit()
        except SQLAlchemyError:
            db.rollback()
            log.exception("Export syslog de l'audit log : état de l'échec non enregistré")
        if journaliser:  # [ASVS 5.0 16.3.4] l'échec d'un contrôle de sécurité est journalisé, sans inonder
            log.warning(
                "Export syslog de l'audit log vers %s (%s) en échec (%s) : %d essai(s) en échec depuis le dernier "
                "message, %d depuis le démarrage. Les entrées restent en base et seront envoyées au retour du "
                "récepteur.", self.destination, self.transport.PROTOCOLE, texte, nombre, total)

    def compteurs(self) -> dict:
        with self._verrou:
            return {"envois": self._envois, "tronquees": self._tronquees}


def _date_entree(ts: str) -> datetime | None:
    try:
        return as_utc(datetime.fromisoformat(ts))
    except (TypeError, ValueError):
        return None


def etat(export: Exportateur | None, db) -> dict:
    """État de l'export pour « État du système », lu dans la base : il vaut quel que soit le processus qui exporte.
    `envois` et `tronquees` sont les compteurs du processus qui répond, depuis son démarrage."""
    if export is None:
        return {"etat": "non configuré", "protocole": "udp", "livraison_garantie": False, "rattrapage": False,
                "destination": None, "max_octets": None, "details": None, "tache": False, "curseur": None,
                "tete": None, "retard": 0, "retard_portails": 0, "retard_depuis": None, "envois": 0, "tronquees": 0,
                "echecs": 0, "dernier_succes": None, "derniere_erreur": None, "derniere_erreur_at": None}
    lignes = {c.cible: c for c in db.scalars(select(AuditExport))}
    console = lignes.get(CIBLE_CONSOLE)
    curseur = console.seq_exporte if console else 0
    tete = db.scalar(select(func.max(AuditEntry.seq))) or 0
    retard_console = max(0, tete - curseur)
    retard_portails = 0
    for t, g, n in db.execute(select(AuditPortail.tenant_id, AuditPortail.generation, func.max(AuditPortail.seq))
                              .group_by(AuditPortail.tenant_id, AuditPortail.generation)):
        c = lignes.get(f"portail:{t}:{g}")
        retard_portails += max(0, n - (c.seq_exporte if c else 0))
    succes = max((as_utc(c.exporte_at) for c in lignes.values() if c.exporte_at), default=None)
    erreur_at = as_utc(console.derniere_erreur_at) if console and console.derniere_erreur_at else None
    maintenant = utcnow()
    seuil = maintenant - timedelta(seconds=export.RETARD_S)
    attente = None
    if retard_console:
        attente = _date_entree(db.scalar(select(AuditEntry.ts).where(AuditEntry.seq > curseur)
                                         .order_by(AuditEntry.seq).limit(1)))
    if erreur_at and (succes is None or erreur_at > succes):
        resume = "en échec"
    elif (attente and attente < seuil) or (retard_portails and (succes is None or succes < seuil)):
        # Une entrée de la console attend depuis trop longtemps, ou des lignes de portails attendent sans aucun
        # envoi récent (leur date est celle du portail, pas celle de leur arrivée dans la console).
        resume = "en retard"
    else:
        resume = "à jour"
    return {
        "etat": resume, "protocole": export.transport.PROTOCOLE,
        # Aucun transport syslog n'accuse réception au niveau applicatif (RFC 5424 §8.5).
        "livraison_garantie": False, "rattrapage": True,
        "destination": export.destination, "max_octets": export.max_octets, "details": export.details,
        "tache": export._fil is not None or export.pilote, "curseur": curseur, "tete": tete,
        "retard": retard_console + retard_portails, "retard_portails": retard_portails,
        "retard_depuis": rfc3339(attente) if attente else None,
        **export.compteurs(),
        "echecs": console.echecs if console else 0,
        "dernier_succes": rfc3339(succes) if succes else None,
        "derniere_erreur": console.derniere_erreur if console else None,
        "derniere_erreur_at": rfc3339(erreur_at) if erreur_at else None,
    }
