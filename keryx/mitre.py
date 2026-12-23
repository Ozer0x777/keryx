"""Enrichissement MITRE ATT&CK en cascade.

1. Wazuh (rule.mitre) → source « wazuh »
2. Table de correspondance Keryx (rule.id, puis rule.groups) → source « table »
3. Sinon vide, source « a_completer » (l'analyste complète : source « manuel »)
Aucune déduction par mots-clés ni par IA.
"""
from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .models import MitreMapping

TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
# Bornes de ce qu'une alerte peut faire entrer dans un ticket (rule.mitre vient du manager Wazuh, donc de l'extérieur).
# ATT&CK compte 14 tactiques et une règle Wazuh cite quelques techniques : vingt de chaque laissent une large marge.
MAX_TECHNIQUES = 20
MAX_TACTIQUES = 20
MAX_NOM = 200            # caractères d'un nom de technique ou de tactique


def valid_technique(tid: str) -> bool:
    return bool(TECHNIQUE_RE.match(tid or ""))


def _as_list(v) -> list:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [v]


def _nom(v) -> str:
    return str(v)[:MAX_NOM]


def from_wazuh(rule: dict) -> list[dict]:
    """Techniques de rule.mitre : chaque identifiant valide, une seule fois, avec le nom de même rang et la liste des
    tactiques de la règle. Borné : MAX_TECHNIQUES techniques, MAX_TACTIQUES tactiques sans doublon, MAX_NOM caractères
    par nom. Sans ces bornes, chaque identifiant recopiait toute la liste des tactiques : une alerte de 45 ko donnait
    un ticket de 47 Mo."""
    m = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    ids = _as_list(m.get("id"))
    techniques = _as_list(m.get("technique"))
    tactics = list(dict.fromkeys(_nom(t) for t in _as_list(m.get("tactic"))))[:MAX_TACTIQUES]
    out, vus = [], set()
    for i, tid in enumerate(ids):
        tid = str(tid)[:16]              # un identifiant valide tient en neuf caractères
        if tid in vus or not valid_technique(tid):
            continue
        vus.add(tid)
        out.append({
            "id": tid,
            "technique": _nom(techniques[i]) if i < len(techniques) else "",
            "tactics": list(tactics),
        })
        if len(out) >= MAX_TECHNIQUES:
            break
    return out


def from_table(db: DbSession, rule_id: str, groups: list[str]) -> list[dict]:
    rows = db.scalars(select(MitreMapping).where(MitreMapping.rule_id == rule_id)).all()
    if not rows and groups:
        rows = db.scalars(select(MitreMapping).where(MitreMapping.rule_group.in_(groups))).all()
    out, seen = [], set()
    for r in rows:
        if r.technique_id in seen:
            continue
        seen.add(r.technique_id)
        out.append({"id": r.technique_id, "technique": r.technique_name, "tactics": [r.tactic] if r.tactic else []})
    return out


def enrich(db: DbSession, rule: dict) -> tuple[list[dict], str]:
    found = from_wazuh(rule)
    if found:
        return found, "wazuh"
    groups = [str(g)[:120] for g in _as_list(rule.get("groups")) if not isinstance(g, (dict, list))]
    found = from_table(db, str(rule.get("id", "")), groups)
    if found:
        return found, "table"
    return [], "a_completer"
