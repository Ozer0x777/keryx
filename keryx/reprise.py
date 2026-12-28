"""Remise en service d'une base restaurée (ADR-0048, section 16.2, défaut 3).

Des tickets ont pu être créés, et leur numéro notifié au client, entre la sauvegarde et la panne. La base restaurée ne
les connaît pas : sans rien faire, elle redonnerait ces numéros à d'autres tickets. La numérotation de chaque client
avance donc d'une marge, et le journal d'audit de la base restaurée l'inscrit : le trou dans les numéros s'explique.
[PDIS IV.2.3.g : la notification ne porte que le numéro du ticket, qui doit donc rester unique]
"""
from __future__ import annotations

from sqlalchemy import select, update
from sqlalchemy.orm import Session as DbSession

from . import audit
from .models import Tenant

MARGE = 1000          # tickets par client : plus qu'un client n'en ouvre entre deux sauvegardes horaires, sauf rafale


def avancer_numerotation(db: DbSession, actor: str, marge: int = MARGE, sauvegarde: str | None = None) -> dict[str, tuple[int, int]]:
    """Avance `next_seq` de chaque client de `marge`, sans valider la transaction. Renvoie clé -> (avant, après)."""
    t = Tenant.__table__          # colonnes nommées : une base restaurée peut être d'un schéma plus ancien
    out = {}
    for ident, cle, avant in db.execute(select(t.c.id, t.c.key, t.c.next_seq).order_by(t.c.key)).all():
        db.execute(update(t).where(t.c.id == ident).values(next_seq=t.c.next_seq + marge))
        out[cle] = (avant, avant + marge)
        audit.record(db, actor, "client.numerotation", "tenant", cle, ident,
                     {"motif": "restauration", "avant": avant, "apres": avant + marge})
    audit.record(db, actor, "base.restauration", None, None, None,
                 {"marge": marge, "clients": len(out), **({"sauvegarde_du": sauvegarde} if sauvegarde else {})})
    return out
