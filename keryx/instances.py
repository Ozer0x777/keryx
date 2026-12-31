"""Registre des processus en marche (ADR-0048, lot 9, section 27 ; constats A1, A9, A12 et A18).

Chaque processus de l'API et du worker s'inscrit en base et donne signe de vie toutes les trente secondes, avec
l'empreinte de ce qui doit être identique partout : clé maîtresse, stockage des pièces, version, fichiers locaux, fichier
de déploiement. « État du système » montre qui tourne et signale ce qui diffère. Aucune valeur n'est gardée, seulement
des empreintes. Un processus dont la clé maîtresse n'est pas celle de la base refuse de démarrer : il écrirait un journal
que les autres ne peuvent pas vérifier. [PDIS IV.3.9, IV.5.1.e]
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import signal
import socket
import threading
from datetime import timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from . import __version__, audit, portee
from .db import horloge
from .ids import as_utc, rfc3339, uuid7
from .models import InstanceKeryx, SystemSetting

log = logging.getLogger("keryx.instances")

INTERVALLE_S = 30
VIVANTE = timedelta(seconds=100)      # trois signes de vie manqués
OUBLI = timedelta(days=1)             # une instance arrêtée reste visible un jour
CLE_MAITRESSE = "cle_maitresse"
TEMOIN = ".keryx-depot"

# Ce qui doit être identique, et entre qui. « role » : comparé seulement entre processus du même rôle (le worker lit des
# fichiers que l'API ne reçoit pas).
COMMUNS = {"cle": "tous", "depot": "tous", "version": "tous", "deploiement": "tous", "fichiers": "role", "controle": "role"}


class CleDifferente(RuntimeError):
    pass


def empreinte_cle(secret_key: str) -> str:
    """Dérivée, à sens unique : ne permet ni de retrouver la clé ni de vérifier un sceau."""
    return hmac.new(secret_key.encode(), b"keryx/empreinte-instance/v1", hashlib.sha256).hexdigest()[:16]


_illisibles: set[str] = set()         # répertoires déjà signalés : un avertissement, pas un toutes les trente secondes


def _temoin(dossier: str, creer: bool = True) -> str | None:
    """Identifiant du répertoire, écrit une fois dedans : deux machines qui lisent le même partage lisent le même.
    `creer` faux : le répertoire n'est jamais créé, son absence veut dire que le partage n'est pas monté."""
    chemin = os.path.join(dossier, TEMOIN)
    try:
        if creer:
            os.makedirs(dossier, exist_ok=True)
        if not os.path.exists(chemin) or not os.path.getsize(chemin):
            _poser(chemin)
        with open(chemin, encoding="ascii") as f:
            _illisibles.discard(dossier)
            return f.read(64).strip() or None
    except (OSError, UnicodeDecodeError) as exc:
        if dossier not in _illisibles:
            _illisibles.add(dossier)
            log.warning("Répertoire %s : témoin illisible (%s)", dossier, type(exc).__name__)
        return None


def _poser(chemin: str) -> None:
    """Le témoin apparaît complet ou pas du tout : deux processus qui démarrent ensemble lisent le même."""
    temporaire = f"{chemin}.{uuid7()}"
    with open(temporaire, "x", encoding="ascii") as f:
        f.write(uuid7())
    try:
        if os.path.exists(chemin) and not os.path.getsize(chemin):
            os.replace(temporaire, chemin)      # témoin vide : écriture interrompue
            return
        try:
            os.link(temporaire, chemin)
        except FileExistsError:
            pass                                # posé entre-temps par un autre processus
        except OSError:                         # partage sans liens physiques
            if not os.path.exists(chemin):
                os.replace(temporaire, chemin)
    finally:
        if os.path.exists(temporaire):
            os.unlink(temporaire)


def _fichiers(settings) -> str:
    """Empreinte du contenu des fichiers locaux réglés : autorités et certificats (constat A18)."""
    h = hashlib.sha256()
    for nom in ("sync_ca", "sync_cert", "syslog_ca", "tsa_ca_file", "tsa_client_cert"):
        chemin = getattr(settings, nom, None)
        if not chemin:
            continue
        h.update(nom.encode() + b"\0")
        try:
            with open(chemin, "rb") as f:
                h.update(hashlib.sha256(f.read(1_000_000)).digest())
        except OSError:
            h.update(b"absent")
    return h.hexdigest()[:16]


def empreintes(settings) -> dict[str, str | None]:
    if settings.storage_backend == "s3":
        depot = "s3:" + hashlib.sha256(f"{settings.s3_bucket}\0{settings.s3_prefix or ''}".encode()).hexdigest()[:16]
    else:
        depot = _temoin(settings.attachments_dir)
    controle = settings.audit_controle_dir
    return {"cle": empreinte_cle(settings.secret_key), "depot": depot, "version": __version__,
            "deploiement": settings.deploiement_empreinte, "fichiers": _fichiers(settings),
            "controle": _temoin(controle, creer=False) if controle else None}


def controler_cle(db, settings) -> None:
    """La première instance inscrit l'empreinte ; les suivantes s'y comparent. Lève CleDifferente."""
    attendue = empreinte_cle(settings.secret_key)
    ligne = db.get(SystemSetting, CLE_MAITRESSE)
    if ligne is None:
        try:
            with db.begin_nested():
                db.add(SystemSetting(key=CLE_MAITRESSE, value={"empreinte": attendue}, updated_by="keryx"))
                db.flush()
            db.commit()
            return
        except IntegrityError:               # une autre instance démarre au même instant
            db.rollback()
            ligne = db.get(SystemSetting, CLE_MAITRESSE)
    if ligne.value.get("empreinte") != attendue:
        raise CleDifferente(
            "KERYX_SECRET_KEY n'est pas la clé de cette base : le journal d'audit deviendrait invérifiable, les secrets et les "
            "pièces illisibles. Reprendre la clé des autres instances (ou celle de la sauvegarde). Changement voulu : "
            "« docker compose run --rm keryx python -m keryx.cli cle-acceptee » (docs/exploitation.md).")


def accepter_cle(db, settings, actor: str) -> bool:
    """Déclare la clé de ce processus comme celle de la base. Faux : elle l'était déjà."""
    attendue = empreinte_cle(settings.secret_key)
    ligne = db.get(SystemSetting, CLE_MAITRESSE)
    avant = ligne.value.get("empreinte") if ligne else None
    if avant == attendue:
        return False
    if ligne:
        ligne.value, ligne.updated_by = {"empreinte": attendue}, actor[:64]
    else:
        db.add(SystemSetting(key=CLE_MAITRESSE, value={"empreinte": attendue}, updated_by=actor[:64]))
    audit.record(db, actor, "base.cle_acceptee", None, None, None, {"avant": avant, "apres": attendue})
    db.commit()
    return True


class Presence:
    """Inscription de ce processus, et son signe de vie dans un fil à part."""

    def __init__(self, session_factory, settings, role: str):
        self.session_factory, self.settings, self.role = session_factory, settings, role
        self.machine = (settings.machine or socket.gethostname())[:80]
        self.id = uuid7()
        self._arret = threading.Event()
        self._fil: threading.Thread | None = None
        self._signalees: set[str] = set()
        self._cle_controlee = False

    def _session(self):
        return portee.session_systeme(self.session_factory, "registre des instances")

    def demarrer(self) -> None:
        """Lève CleDifferente. Une base injoignable n'empêche pas de démarrer : l'inscription se fera plus tard."""
        try:
            self.signe()
        except SQLAlchemyError as exc:
            log.warning("Instance non inscrite (%s) : nouvel essai dans %s s.", type(exc).__name__, INTERVALLE_S)
        self._fil = threading.Thread(target=self._boucle, name="presence", daemon=True)
        self._fil.start()

    def _boucle(self) -> None:
        while not self._arret.wait(INTERVALLE_S):
            try:
                self.signe()
            except CleDifferente as exc:
                # Base injoignable au démarrage, revenue depuis : même refus, plus tard. SIGTERM : arrêt propre.
                log.critical("%s", exc)
                os.kill(os.getpid(), signal.SIGTERM)
                return
            except Exception as exc:  # noqa: BLE001 - le registre ne doit jamais arrêter le service
                log.warning("Signe de vie non inscrit (%s)", type(exc).__name__)

    def signe(self) -> None:
        with self._session() as db:
            if not self._cle_controlee:
                controler_cle(db, self.settings)
                self._cle_controlee = True
            maintenant = horloge(db)
            valeurs = {"vue_at": maintenant, "empreintes": empreintes(self.settings)}
            if not db.execute(update(InstanceKeryx).where(InstanceKeryx.id == self.id).values(**valeurs)
                              .execution_options(synchronize_session=False)).rowcount:
                db.add(InstanceKeryx(id=self.id, machine=self.machine, role=self.role, processus=os.getpid(),
                                     demarree_at=maintenant, **valeurs))
                db.flush()
            db.execute(delete(InstanceKeryx).where(InstanceKeryx.vue_at < maintenant - OUBLI)
                       .execution_options(synchronize_session=False))
            db.commit()
            ecarts = {e["quoi"] for e in etat(db)["ecarts"]}
        for quoi in sorted(ecarts - self._signalees):
            log.error("Instances de Keryx différentes : %s (voir État du système).", quoi)
        self._signalees = ecarts

    def arreter(self) -> None:
        """Arrêt propre : l'instance quitte le registre aussitôt."""
        self._arret.set()
        if self._fil is not None:
            self._fil.join(5)
        try:
            with self._session() as db:
                db.execute(delete(InstanceKeryx).where(InstanceKeryx.id == self.id)
                           .execution_options(synchronize_session=False))
                db.commit()
        except SQLAlchemyError:
            pass                               # base injoignable : la ligne s'efface d'elle-même au bout d'un jour


def etat(db) -> dict:
    """Instances connues, et ce qui diffère entre celles qui sont en marche."""
    base = as_utc(db.scalar(select(horloge(db)))) if db.get_bind().dialect.name == "postgresql" else as_utc(horloge(db))
    lignes = db.scalars(select(InstanceKeryx).order_by(InstanceKeryx.machine, InstanceKeryx.role, InstanceKeryx.demarree_at)
                        .execution_options(populate_existing=True)).all()
    liste, vivantes = [], []
    for i in lignes:
        en_marche = base - as_utc(i.vue_at) < VIVANTE
        if en_marche:
            vivantes.append(i)
        liste.append({"machine": i.machine, "role": i.role, "processus": i.processus, "en_marche": en_marche,
                      "version": (i.empreintes or {}).get("version"), "demarree_at": rfc3339(i.demarree_at),
                      "vue_at": rfc3339(i.vue_at)})
    ecarts = []
    for quoi, portee_ in COMMUNS.items():
        for role in ("api", "worker") if portee_ == "role" else (None,):
            groupes: dict[str | None, set[str]] = {}
            for i in vivantes:
                if role is None or i.role == role:
                    groupes.setdefault((i.empreintes or {}).get(quoi), set()).add(i.machine)
            if len(groupes) > 1:
                ecarts.append({"quoi": quoi, "role": role, "machines": sorted(set().union(*groupes.values()))})
    return {"liste": liste, "ecarts": ecarts}
