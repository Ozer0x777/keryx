"""Journal d'audit chaîné (HMAC-SHA256) + points de contrôle + export syslog RFC 5424.

[PDIS IV.3.9.c] tous les accès et actions sont journalisés.
[ISO/IEC 27002:2022 8.15] protection des journaux :
- chaque entrée est scellée par un HMAC qui inclut le sceau de la précédente ; la clé est
  dérivée de KERYX_SECRET_KEY et n'est pas dans la base : réécrire la chaîne exige la clé ;
- la troncature (suppression des dernières entrées) se détecte en comparant à un point de
  contrôle conservé hors de Keryx (`keryx checkpoint` archivé).

Export syslog (`ExportSyslog`) : une copie de confort, pas une garantie. Un datagramme UDP par entrée
(RFC 5426), envoyé une seule fois après le commit de la requête de l'API : aucune garantie de livraison,
aucun nouvel essai, aucun rattrapage. Les entrées écrites par la ligne de commande, par les tâches de fond
et le journal rapatrié des portails ne sont pas exportés. Ce flux ne suffit donc pas à détecter une
troncature du journal ; correction prévue en 0.17.0 (complément du 22/12/2026 de l'ADR-0007). En attendant,
les échecs d'envoi sont comptés, écrits au journal applicatif [ASVS 5.0 16.3.4] et affichés dans
« État du système », et chaque ligne est bornée (RFC 5424 §6.1, RFC 5426 §3.2).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import socket
import threading
import time
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .db import serialize_writes
from .ids import rfc3339, utcnow
from .models import AuditEntry

log = logging.getLogger("keryx.audit")

GENESIS = "0" * 64
AUDIT_LOCK_ID = 0x6B65727978  # « keryx »


class _Key:
    value: bytes | None = None


_KEY = _Key()


def cle_scellement(secret_key_b64: str) -> bytes:
    """Clé de scellement du journal, dérivée de la clé maîtresse (séparation des usages)."""
    import base64
    master = base64.b64decode(secret_key_b64)
    return hmac.new(master, b"keryx-audit-chain-v1", hashlib.sha256).digest()


def configure(secret_key_b64: str) -> None:
    _KEY.value = cle_scellement(secret_key_b64)


def verifier_sceau(cle: bytes, e: dict) -> bool:
    """Vérifie le sceau d'une entrée d'un autre journal Keryx (portail séparé, ADR-0037) avec sa clé de scellement."""
    try:
        payload = _payload(e["seq"], e["ts"], e["actor"], e["action"], e.get("object_type"), e.get("object_id"),
                           e.get("tenant_id"), e.get("details"))
        attendu = hmac.new(cle, (e["prev_hash"] + _canonical(payload)).encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(attendu, str(e["hash"]))
    except (KeyError, TypeError):
        return False


def _neutralize(value: str) -> str:
    """Remplace tout caractère de contrôle (retour ligne inclus) : empêche l'injection de lignes."""
    return "".join(c if (c >= " " and c != "\x7f") else f"\\x{ord(c):02x}" for c in value)


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _seal(prev_hash: str, payload: dict[str, Any]) -> str:
    if _KEY.value is None:
        raise RuntimeError("Journal d'audit non configuré (audit.configure).")
    return hmac.new(_KEY.value, (prev_hash + _canonical(payload)).encode("utf-8"), hashlib.sha256).hexdigest()


def _payload(seq: int, entry_ts: str, actor: str, action: str, object_type, object_id, tenant_id, details) -> dict:
    return {
        "seq": seq, "ts": entry_ts, "actor": actor, "action": action, "object_type": object_type,
        "object_id": object_id, "tenant_id": tenant_id, "details": details or {},
    }


def record(
    db: DbSession,
    actor: str,
    action: str,
    object_type: str | None = None,
    object_id: str | None = None,
    tenant_id: str | None = None,
    details: dict | None = None,
) -> AuditEntry:
    # Sérialise l'ajout : deux transactions ne doivent jamais chaîner sur la même entrée.
    serialize_writes(db, AUDIT_LOCK_ID)
    last = db.scalars(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)).first()
    prev = last.hash if last else GENESIS
    seq = (last.seq + 1) if last else 1
    ts = rfc3339(utcnow())
    actor = actor[:120]
    payload = _payload(seq, ts, actor, action, object_type, object_id, tenant_id, details)
    entry = AuditEntry(
        seq=seq, ts=ts, actor=actor, action=action, object_type=object_type, object_id=object_id,
        tenant_id=tenant_id, details=details or {}, prev_hash=prev, hash=_seal(prev, payload),
    )
    db.add(entry)
    db.flush()
    db.info.setdefault("audit_new", []).append(entry)  # export syslog après commit
    return entry


def verify_chain(db: DbSession, checkpoint: tuple[int, str] | None = None) -> tuple[bool, int | None]:
    """Recalcule toute la chaîne. Avec un point de contrôle (seq, sceau) conservé à l'extérieur,
    détecte aussi la suppression des dernières entrées. Renvoie (ok, première entrée en défaut)."""
    prev, expected_seq, seen = GENESIS, 1, {}
    for e in db.scalars(select(AuditEntry).order_by(AuditEntry.seq)):
        payload = _payload(e.seq, e.ts, e.actor, e.action, e.object_type, e.object_id, e.tenant_id, e.details)
        if e.seq != expected_seq or e.prev_hash != prev or not hmac.compare_digest(e.hash, _seal(prev, payload)):
            return False, e.seq
        seen[e.seq] = e.hash
        prev, expected_seq = e.hash, e.seq + 1
    if checkpoint is not None:
        seq, seal = checkpoint
        if seen.get(seq) != seal:
            return False, seq
    return True, None


def head(db: DbSession) -> tuple[int, str]:
    last = db.scalars(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)).first()
    return (last.seq, last.hash) if last else (0, GENESIS)


SYSLOG_MIN_OCTETS = 480      # RFC 5424 §6.1 : tout récepteur doit accepter 480 octets
SYSLOG_MAX_UDP = 65507       # charge utile maximale d'un datagramme UDP sur IPv4


def _utf8(s: str) -> bytes:
    # Les entrées du journal sont de l'UTF-8 valide (le scellement l'exige) ; seul un nom d'hôte venu de
    # l'environnement pourrait ne pas l'être : il est alors échappé plutôt que de faire échouer l'envoi.
    return s.encode("utf-8", "backslashreplace")


def _octets(s: str) -> int:
    return len(_utf8(s))


def _ligne_syslog(entry: AuditEntry, hostname: str, app: str, max_octets: int | None) -> tuple[str, bool]:
    """Ligne RFC 5424 d'une entrée et indication « message remplacé par un résumé »."""
    def sd_escape(v: str) -> str:
        v = v.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")
        return _neutralize(v)

    def ligne(actor: str, objet: str, msg: str) -> str:
        sd = (
            f'[keryx@32473 seq="{entry.seq}" actor="{sd_escape(actor)}" '
            f'action="{sd_escape(entry.action)}" object="{sd_escape(objet)}" '
            f'hash="{entry.hash}"]'
        )
        return f"<110>1 {entry.ts} {_neutralize(hostname)} {app} - AUDIT {sd} {msg}"

    actor, objet = entry.actor, entry.object_id or "-"
    details = _canonical(entry.details or {})  # json.dumps échappe déjà les caractères de contrôle
    complete = ligne(actor, objet, details)
    if max_octets is None or _octets(complete) <= max_octets:
        return complete, False
    # Au-delà de la borne, un récepteur peut tronquer ou rejeter (RFC 5424 §6.1, RFC 5426 §3.2) : le bloc
    # structuré (numéro, acteur, action, objet, sceau) reste intact et le message devient un résumé, avec
    # l'empreinte des détails canoniques pour les rapprocher du journal en base.
    empreinte = hashlib.sha256(_utf8(details)).hexdigest()
    resume = f'{{"tronque":true,"octets":{_octets(details)},"details_sha256":"{empreinte}"}}'
    courte = ligne(actor, objet, resume)
    # Dernier recours (borne très basse, acteur ou objet démesuré) : l'objet puis l'acteur sont raccourcis,
    # jamais le numéro ni le sceau. Le résumé le signale par "bloc_tronque".
    if _octets(courte) > max_octets:
        resume = resume[:-1] + ',"bloc_tronque":true}'
        for champ in ("objet", "actor"):
            while _octets(courte := ligne(actor, objet, resume)) > max_octets and (objet if champ == "objet" else actor):
                retrait = max(1, (_octets(courte) - max_octets) // 4)
                if champ == "objet":
                    objet = objet[:-retrait]
                else:
                    actor = actor[:-retrait]
        if _octets(courte) > max_octets:  # nom d'hôte démesuré : coupe franche, la borne prime
            courte = _utf8(courte)[:max_octets].decode("utf-8", "ignore")
    return courte, True


def to_syslog(entry: AuditEntry, hostname: str, app: str = "keryx", max_octets: int | None = None) -> str:
    """Formate une entrée au format RFC 5424.
    PRI = facility 13 (log audit) * 8 + severity 6 (informational) = 110.
    Avec `max_octets`, la ligne ne dépasse jamais cette taille : au-delà, le message (les détails) est remplacé
    par `{"tronque":true,"octets":N,"details_sha256":"…"}`, N étant la taille des détails canoniques."""
    return _ligne_syslog(entry, hostname, app, max_octets)[0]


class ExportSyslog:
    """Envoi du journal d'audit en syslog UDP (RFC 5426) et état de cet envoi.

    UDP ne garantit ni la livraison ni l'ordre (RFC 5426 §4.1, §4.4, §5.4) : « à jour » signifie seulement
    que le dernier datagramme a été remis au réseau sans erreur. L'état est gardé en mémoire du processus
    (remis à zéro au redémarrage, propre à chaque processus de l'API) et protégé par un verrou.

    - Résolution IPv4 et IPv6 (getaddrinfo), gardée en mémoire : une adresse littérale n'interroge jamais de
      résolveur ; un nom est résolu au plus une fois par minute, par un seul fil à la fois. Pendant ce temps
      les autres requêtes emploient la dernière adresse connue, ou comptent un échec, sans attendre.
    - Une seule socket, connectée et non bloquante, réutilisée sous le verrou. Connectée : le noyau rapporte
      alors à l'envoi suivant un refus de la destination (ICMP « port inaccessible »), qu'une socket neuve
      par envoi ne verrait jamais.
    """

    PROTOCOLE = "udp"
    TTL_RESOLUTION_S = 60.0     # durée de vie d'une résolution réussie
    TTL_ECHEC_S = 30.0          # délai avant un nouvel essai de résolution après un échec
    JOURNAL_S = 60.0            # au plus un message d'échec par minute au journal applicatif

    def __init__(self, host: str, port: int = 514, hostname: str = "keryx", max_octets: int = 1024) -> None:
        self.host, self.port, self.hostname = host, int(port), hostname
        self.max_octets = min(max(int(max_octets), SYSLOG_MIN_OCTETS), SYSLOG_MAX_UDP)
        self._verrou = threading.Lock()            # état, socket et cache de résolution
        self._resolution = threading.Lock()        # un seul fil interroge le résolveur
        self._adresses: list[tuple] = []           # [(famille, adresse de socket)] de la dernière résolution réussie
        self._expire = 0.0
        self._erreur_resolution: OSError | None = None
        self._prise: socket.socket | None = None
        self._cible: tuple | None = None
        self._envois = self._echecs = self._tronquees = self._echecs_non_journalises = 0
        self._dernier_succes: datetime | None = None
        self._derniere_erreur: str | None = None
        self._derniere_erreur_at: datetime | None = None
        self._en_echec = False
        self._journal_at: float | None = None

    @property
    def destination(self) -> str:
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"

    # -- résolution
    def _resoudre(self) -> list[tuple]:
        now = time.monotonic()
        with self._verrou:
            adresses, expire, erreur = self._adresses, self._expire, self._erreur_resolution
        if now < expire:
            if adresses:
                return adresses
            raise erreur or OSError("résolution de nom en échec")
        if not self._resolution.acquire(blocking=False):
            if adresses:
                return adresses     # un autre fil interroge le résolveur : dernière adresse connue
            raise OSError("résolution de nom en cours")
        try:
            try:
                infos = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_DGRAM)
                trouvees = list(dict.fromkeys((famille, adresse) for famille, _t, _p, _n, adresse in infos))
                if not trouvees:
                    raise OSError("aucune adresse pour ce nom")
            except OSError as exc:
                with self._verrou:
                    self._expire = time.monotonic() + self.TTL_ECHEC_S
                    self._erreur_resolution = exc
                    connues = self._adresses
                if connues:
                    return connues  # le résolveur ne répond plus : la dernière adresse connue reste employée
                raise
            with self._verrou:
                self._adresses, self._erreur_resolution = trouvees, None
                self._expire = time.monotonic() + self.TTL_RESOLUTION_S
            return trouvees
        finally:
            self._resolution.release()

    # -- socket (appelée sous le verrou)
    def _fermer(self) -> None:
        if self._prise is not None:
            try:
                self._prise.close()
            except OSError:
                pass
        self._prise = self._cible = None

    def _ouvrir(self, adresses: list[tuple]) -> socket.socket:
        if self._prise is not None and self._cible in adresses:
            return self._prise
        self._fermer()
        erreur: OSError = OSError("aucune adresse joignable")
        for famille, adresse in adresses:
            prise = None
            try:
                prise = socket.socket(famille, socket.SOCK_DGRAM)
                prise.setblocking(False)    # tampon plein : un échec compté, jamais une requête bloquée
                prise.connect(adresse)      # UDP : aucun paquet émis, fixe la destination et la route
            except OSError as exc:
                erreur = exc
                if prise is not None:
                    prise.close()
                continue
            self._prise, self._cible = prise, (famille, adresse)
            return prise
        raise erreur

    def _emettre(self, donnees: bytes) -> None:
        adresses = self._resoudre()
        with self._verrou:
            try:
                self._ouvrir(adresses).send(donnees)
            except ConnectionRefusedError:
                # Refus rapporté pour un datagramme précédent ; celui-ci n'est pas parti. Un second essai
                # immédiat le remet au réseau (le récepteur est peut-être revenu), l'échec reste compté.
                try:
                    self._ouvrir(adresses).send(donnees)
                except OSError:
                    self._fermer()
                raise
            except OSError:
                self._fermer()
                raise

    # -- envoi et état
    def envoyer(self, entry: AuditEntry) -> bool:
        """Envoie une entrée. Ne lève jamais d'erreur de réseau : l'échec est compté, daté et journalisé."""
        try:
            ligne, tronquee = _ligne_syslog(entry, self.hostname, "keryx", self.max_octets)
            self._emettre(_utf8(ligne))
        except OSError as exc:
            self._echec(exc)
            return False
        with self._verrou:
            self._envois += 1
            self._tronquees += 1 if tronquee else 0
            self._dernier_succes = utcnow()
            retabli, self._en_echec = self._en_echec, False
            if retabli:
                self._journal_at = None
        if retabli:
            log.info("Export syslog du journal d'audit vers %s : envoi de nouveau accepté.", self.destination)
        return True

    def _echec(self, exc: Exception) -> None:
        texte = _neutralize(f"{type(exc).__name__} : {exc}")[:300]
        now = time.monotonic()
        with self._verrou:
            self._echecs += 1
            self._echecs_non_journalises += 1
            self._derniere_erreur, self._derniere_erreur_at, self._en_echec = texte, utcnow(), True
            journaliser = self._journal_at is None or now - self._journal_at >= self.JOURNAL_S
            if journaliser:
                self._journal_at, nombre, self._echecs_non_journalises = now, self._echecs_non_journalises, 0
            total, succes = self._echecs, self._dernier_succes
        if journaliser:  # [ASVS 5.0 16.3.4] l'échec d'un contrôle de sécurité est journalisé, sans inonder
            log.warning(
                "Export syslog du journal d'audit vers %s en échec (%s) : %d entrée(s) non envoyée(s) depuis le "
                "dernier message, %d depuis le démarrage ; dernier envoi réussi : %s. Ces entrées ne seront pas "
                "renvoyées (UDP, sans rattrapage) ; elles restent dans le journal en base.",
                self.destination, texte, nombre, total, rfc3339(succes) if succes else "aucun")

    def etat(self) -> dict:
        with self._verrou:
            if self._en_echec:
                resume = "en échec"
            elif self._envois:
                resume = "à jour"
            else:
                resume = "configuré, aucun envoi depuis le démarrage"
            return {
                "etat": resume, "protocole": self.PROTOCOLE, "livraison_garantie": False,
                "destination": self.destination, "max_octets": self.max_octets,
                "envois": self._envois, "tronquees": self._tronquees, "echecs": self._echecs,
                "dernier_succes": rfc3339(self._dernier_succes) if self._dernier_succes else None,
                "derniere_erreur": self._derniere_erreur,
                "derniere_erreur_at": rfc3339(self._derniere_erreur_at) if self._derniere_erreur_at else None,
            }


def etat_export(export: ExportSyslog | None) -> dict:
    """État de l'export pour « État du système », y compris quand il n'est pas configuré."""
    if export is not None:
        return export.etat()
    return {"etat": "non configuré", "protocole": ExportSyslog.PROTOCOLE, "livraison_garantie": False,
            "destination": None, "max_octets": None, "envois": 0, "tronquees": 0, "echecs": 0,
            "dernier_succes": None, "derniere_erreur": None, "derniere_erreur_at": None}
