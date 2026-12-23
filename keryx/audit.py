"""Journal d'audit chaîné (HMAC-SHA256) + points de contrôle + export syslog RFC 5424.

[PDIS IV.3.9.c] tous les accès et actions sont journalisés.
[ISO/IEC 27002:2022 8.15] protection des journaux :
- chaque entrée est scellée par un HMAC qui inclut le sceau de la précédente ; la clé est
  dérivée de KERYX_SECRET_KEY et n'est pas dans la base : réécrire la chaîne exige la clé ;
- la troncature (suppression des dernières entrées) se détecte en comparant à un point de
  contrôle conservé hors de Keryx (`keryx checkpoint` archivé, ou point de contrôle automatique de
  `keryx/controle_audit.py` : complément du 23/12/2026 de l'ADR-0007 sur les points de contrôle automatiques).

Export syslog : ce module ne fait que formater une entrée en ligne RFC 5424 (`to_syslog`). L'envoi est fait par
l'exportateur à curseur de `keryx/export_audit.py`, qui relit la table : toute entrée validée, quel que soit son
écrivain (API, ligne de commande, tâches de fond, journal rapatrié des portails), finit exportée, avec rattrapage
après une panne (complément du 23/12/2026 de l'ADR-0007).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
from typing import Any, NamedTuple

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import portee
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


# Forme des champs qu'une entrée recopie tels quels dans sa ligne syslog : date RFC 3339 stricte, sceaux en
# hexadécimal. Le sceau ne garantit pas cette forme pour le journal d'un portail, qui détient sa propre clé.
_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})")
_SCEAU = re.compile(r"[0-9a-f]{64}")


def date_bien_formee(ts) -> bool:
    return isinstance(ts, str) and _TS.fullmatch(ts) is not None


def sceau_bien_forme(sceau) -> bool:
    return isinstance(sceau, str) and _SCEAU.fullmatch(sceau) is not None


def verifier_sceau(cle: bytes, e: dict) -> bool:
    """Vérifie le sceau d'une entrée d'un autre journal Keryx (portail séparé, ADR-0037) avec sa clé de scellement.
    Une entrée dont la date ou les sceaux n'ont pas la forme attendue est refusée, même bien scellée : la clé est
    celle du portail, et ces champs sortent ensuite dans le flux syslog de la console."""
    try:
        if not (date_bien_formee(e["ts"]) and sceau_bien_forme(e["hash"]) and sceau_bien_forme(e["prev_hash"])):
            return False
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
    # La chaîne est unique pour l'instance : sa dernière entrée se lit quelle que soit la portée de la session.
    with portee.systeme(db, "chaîne du journal d'audit"):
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
    db.info["audit_ecrit"] = True  # l'API réveille l'exportateur après le commit (keryx/export_audit.py)
    return entry


class Verification(NamedTuple):
    """Résultat d'une vérification de la chaîne. `seq_defaut` : numéro de la première entrée en défaut (entrée
    modifiée, numéro manquant, point de contrôle introuvable). `tete_seq`, `tete_sceau` : dernière entrée vérifiée."""
    ok: bool
    seq_defaut: int | None
    motif: str | None
    tete_seq: int
    tete_sceau: str
    entrees: int


MOTIF_SCEAU = "sceau faux"
MOTIF_CHAINAGE = "chaînage rompu"
MOTIF_MANQUANTE = "entrée manquante"
MOTIF_POINT = "point de contrôle absent ou différent"
LOT_VERIFICATION = 2000


def _lots(db: DbSession, apres: int, relacher: bool):
    """Entrées de numéro supérieur à `apres`, dans l'ordre, lues par lots (colonnes seules : rien ne reste dans la
    session, la mémoire est bornée quel que soit le volume). `relacher` : la transaction est rendue après chaque lot,
    pour ne pas tenir la base pendant une longue vérification ; le journal étant en ajout seul, la lecture reste
    cohérente d'un lot à l'autre."""
    colonnes = select(AuditEntry.seq, AuditEntry.ts, AuditEntry.actor, AuditEntry.action, AuditEntry.object_type,
                      AuditEntry.object_id, AuditEntry.tenant_id, AuditEntry.details, AuditEntry.prev_hash,
                      AuditEntry.hash).order_by(AuditEntry.seq).limit(LOT_VERIFICATION)
    while True:
        lot = db.execute(colonnes.where(AuditEntry.seq > apres)).all()
        if relacher:
            db.rollback()
        if not lot:
            return
        yield from lot
        apres = lot[-1].seq


def verifier(db: DbSession, depuis: tuple[int, str] | None = None, checkpoint: tuple[int, str] | None = None,
             relacher: bool = False) -> Verification:
    """Recalcule la chaîne et les sceaux, en flux.

    `depuis` (numéro, sceau) : vérification incrémentale à partir d'un point de contrôle déjà vérifié. L'entrée du
    point est relue et rescellée (elle doit porter ce sceau), puis tout ce qui la suit ; ce qui la précède n'est pas
    relu. Sans `depuis` : toute la chaîne depuis la première entrée.
    `checkpoint` (numéro, sceau) : point de contrôle conservé à l'extérieur ; l'entrée de ce numéro doit exister et
    porter ce sceau, ce qui détecte la suppression des dernières entrées. Le couple (0, GENESIS) est celui d'un journal
    vide : toujours cohérent."""
    prev, attendu, n = GENESIS, 1, 0
    premiere = depuis is not None and depuis[0] > 0
    if premiere:
        attendu = depuis[0]
    vu = checkpoint is None or checkpoint[0] <= 0 and checkpoint[1] == GENESIS
    for e in _lots(db, attendu - 1, relacher):
        if e.seq != attendu:
            return Verification(False, attendu, MOTIF_POINT if premiere else MOTIF_MANQUANTE, attendu - 1, prev, n)
        if premiere:
            # Entrée du point de contrôle : son chaînage vers l'arrière n'est pas relu, son sceau l'est.
            if not hmac.compare_digest(e.hash, depuis[1]):
                return Verification(False, e.seq, MOTIF_POINT, attendu - 1, prev, n)
            prev = e.prev_hash
        elif e.prev_hash != prev:
            return Verification(False, e.seq, MOTIF_CHAINAGE, attendu - 1, prev, n)
        payload = _payload(e.seq, e.ts, e.actor, e.action, e.object_type, e.object_id, e.tenant_id, e.details)
        if not hmac.compare_digest(e.hash, _seal(prev, payload)):
            return Verification(False, e.seq, MOTIF_SCEAU, attendu - 1, prev, n)
        if checkpoint is not None and e.seq == checkpoint[0]:
            if not hmac.compare_digest(e.hash, checkpoint[1]):
                return Verification(False, e.seq, MOTIF_POINT, attendu - 1, prev, n)
            vu = True
        premiere = False
        prev, attendu, n = e.hash, e.seq + 1, n + 1
    if premiere:      # l'entrée du point de contrôle n'existe plus
        return Verification(False, attendu, MOTIF_POINT, attendu - 1, prev, n)
    if not vu:
        return Verification(False, checkpoint[0], MOTIF_POINT, attendu - 1, prev, n)
    return Verification(True, None, None, attendu - 1, prev, n)


def verify_chain(db: DbSession, checkpoint: tuple[int, str] | None = None) -> tuple[bool, int | None]:
    """Recalcule toute la chaîne. Avec un point de contrôle (seq, sceau) conservé à l'extérieur,
    détecte aussi la suppression des dernières entrées. Renvoie (ok, première entrée en défaut)."""
    with portee.systeme(db, "vérification de la chaîne du journal d'audit"):
        r = verifier(db, checkpoint=checkpoint)
    return r.ok, r.seq_defaut


def head(db: DbSession) -> tuple[int, str]:
    with portee.systeme(db, "tête de la chaîne du journal d'audit"):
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


def _ligne_syslog(entry, hostname: str, app: str, max_octets: int | None, masquer: bool = False,
                  params: tuple[tuple[str, str], ...] = ()) -> tuple[str, bool]:
    """Ligne RFC 5424 d'une entrée et indication « ligne raccourcie pour tenir dans la borne ».

    `entry` est une entrée du journal de la console ou une ligne du journal rapatrié d'un portail (mêmes champs).
    `masquer` : le message ne porte que l'empreinte SHA-256 des détails canoniques, jamais leur contenu
    (ADR-0041 décision 1). `params` : paramètres ajoutés à la fin du bloc structuré, après le sceau."""
    def sd_escape(v: str) -> str:
        v = v.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")
        return _neutralize(v)

    suite = "".join(f' {nom}="{sd_escape(valeur)}"' for nom, valeur in params)
    # Date et sceau : recopiés seulement sous leur forme stricte. Une date d'une autre forme devient « - » (valeur
    # absente, RFC 5424 §6.2.3) et un sceau d'une autre forme est échappé comme tout paramètre : une entrée venue
    # d'un portail ne peut ni couper la ligne ni fermer le bloc structuré avant le paramètre « origine ».
    date = entry.ts if date_bien_formee(entry.ts) else "-"
    sceau = entry.hash if sceau_bien_forme(entry.hash) else sd_escape(str(entry.hash))

    def ligne(actor: str, objet: str, msg: str) -> str:
        sd = (
            f'[keryx@32473 seq="{entry.seq}" actor="{sd_escape(actor)}" '
            f'action="{sd_escape(entry.action)}" object="{sd_escape(objet)}" '
            f'hash="{sceau}"{suite}]'
        )
        return f"<110>1 {date} {_neutralize(hostname)} {app} - AUDIT {sd} {msg}"

    actor, objet = entry.actor, entry.object_id or "-"
    details = _canonical(entry.details or {})  # json.dumps échappe déjà les caractères de contrôle
    empreinte = hashlib.sha256(_utf8(details)).hexdigest()
    if masquer:
        resume = f'{{"details_sha256":"{empreinte}"}}'
        courte = ligne(actor, objet, resume)
        if max_octets is None or _octets(courte) <= max_octets:
            return courte, False
    else:
        complete = ligne(actor, objet, details)
        if max_octets is None or _octets(complete) <= max_octets:
            return complete, False
        # Au-delà de la borne, un récepteur peut tronquer ou rejeter (RFC 5424 §6.1, RFC 5426 §3.2) : le bloc
        # structuré (numéro, acteur, action, objet, sceau) reste intact et le message devient un résumé, avec
        # l'empreinte des détails canoniques pour les rapprocher du journal en base.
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


def to_syslog(entry, hostname: str, app: str = "keryx", max_octets: int | None = None, masquer: bool = False,
              params: tuple[tuple[str, str], ...] = ()) -> str:
    """Formate une entrée au format RFC 5424.
    PRI = facility 13 (log audit) * 8 + severity 6 (informational) = 110.
    Avec `max_octets`, la ligne ne dépasse jamais cette taille : au-delà, le message (les détails) est remplacé
    par `{"tronque":true,"octets":N,"details_sha256":"…"}`, N étant la taille des détails canoniques.
    Avec `masquer`, le message est toujours `{"details_sha256":"…"}` : le contenu des détails ne sort pas."""
    return _ligne_syslog(entry, hostname, app, max_octets, masquer, params)[0]
