"""Remise en service d'une base restaurée (ADR-0048, section 16.2, défaut 3) ou d'un réplica promu (section 24).

Des tickets ont pu être créés, et leur numéro notifié au client, entre la sauvegarde et la panne. La base restaurée ne
les connaît pas : sans rien faire, elle redonnerait ces numéros à d'autres tickets. La numérotation de chaque client
avance donc d'une marge, et le journal d'audit de la base restaurée l'inscrit : le trou dans les numéros s'explique.
[PDIS IV.2.3.g : la notification ne porte que le numéro du ticket, qui doit donc rester unique]
"""
from __future__ import annotations

from sqlalchemy import func, inspect, select, update
from sqlalchemy.orm import Session as DbSession

from . import audit
from .models import Reglage, SystemSetting, Tenant
from .reglages import CLE_NUMEROTATION, PLAGE_WAZUH

MARGE = 1000          # tickets par client : plus qu'un client n'en ouvre entre deux sauvegardes horaires, sauf rafale
MARGE_BASCULE = 100   # réplica promu : quelques secondes perdues au plus, pas des heures
MARGE_REGLAGES = 100  # réglages par client, et règles Wazuh numérotées (plage de 10 000 pour toute l'instance)


def avancer_numerotation(db: DbSession, actor: str, marge: int = MARGE, sauvegarde: str | None = None,
                         motif: str = "restauration") -> dict[str, tuple[int, int]]:
    """Avance `next_seq` de chaque client de `marge`, sans valider la transaction. Renvoie clé -> (avant, après)."""
    t = Tenant.__table__          # colonnes nommées : une base restaurée peut être d'un schéma plus ancien
    out, idents = {}, {}
    for ident, cle in db.execute(select(t.c.id, t.c.key).order_by(t.c.key)).all():
        apres = db.scalar(update(t).where(t.c.id == ident).values(next_seq=t.c.next_seq + marge).returning(t.c.next_seq))
        out[cle] = (apres - marge, apres)
        idents[cle] = ident
    # Après une bascule, le service est ouvert : tous les clients d'abord, le journal ensuite, comme l'ingestion. D'autres
    # chemins font l'inverse (réglage d'un client) : PostgreSQL peut annuler cette transaction, l'appelant la refait.
    for cle, (avant, apres) in out.items():
        audit.record(db, actor, "client.numerotation", "tenant", cle, idents[cle],
                     {"motif": motif, "avant": avant, "apres": apres})
    _avancer_reglages(db, actor, min(marge, MARGE_REGLAGES))
    audit.record(db, actor, f"base.{motif}", None, None, None,
                 {"marge": marge, "clients": len(out), **({"sauvegarde_du": sauvegarde} if sauvegarde else {})})
    return out


def _avancer_reglages(db: DbSession, actor: str, marge: int) -> None:
    """Même risque pour les réglages (`ACME-R3`) et pour les règles Wazuh numérotées, déjà posées sur un manager : un
    plancher, lu par keryx/reglages.py, empêche de redonner leurs numéros [PDIS IV.2.1.n]."""
    colonnes = {}
    for table in ("reglages", "system_settings"):
        if not inspect(db.connection()).has_table(table):
            return                    # schéma antérieur aux réglages : aucun numéro n'a pu être donné
        colonnes[table] = {c["name"] for c in inspect(db.connection()).get_columns(table)}
    r, t = Reglage.__table__, Tenant.__table__
    ligne = db.get(SystemSetting, CLE_NUMEROTATION)
    avant = dict(ligne.value) if ligne else {}
    seqs, connus = avant.get("seq", {}), dict(db.execute(select(r.c.tenant_id, func.max(r.c.seq)).group_by(r.c.tenant_id)).all())
    valeur = {"seq": {i: max(connus.get(i) or 0, seqs.get(i, 0)) + marge for i in db.scalars(select(t.c.id))}}
    if "numero_wazuh" in colonnes["reglages"]:
        dernier = max(db.scalar(select(func.max(r.c.numero_wazuh))) or 0, avant.get("wazuh", 0), PLAGE_WAZUH[0] - 1)
        valeur["wazuh"] = min(dernier + marge, PLAGE_WAZUH[1])
    if ligne:
        ligne.value, ligne.updated_by = valeur, actor[:64]
    else:
        db.add(SystemSetting(key=CLE_NUMEROTATION, value=valeur, updated_by=actor[:64]))
    db.flush()
