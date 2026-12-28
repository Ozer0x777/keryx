"""Garde-fou contre les rafales de tickets (ADR-0048, section 16.1, décision 1).

Le dédoublonnage regroupe une règle sur un même agent : une règle qui se déclenche sur mille machines ouvre mille
tickets. Au-delà de SEUIL nouveaux tickets d'une même règle chez un client en FENETRE, l'équipe reçoit un seul message
(répété chaque heure si la rafale dure) et la console affiche un bandeau. Les tickets sont tous créés, et rien ne
change pour le client (ses notifications, PDIS IV.2.3.g, partent comme avant). Pendant la rafale, l'astreinte n'est plus appelée ticket par ticket, sauf pour un
ticket protégé : criticité Élevée ou Critique, équipement sensible ou vital.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from . import audit
from .ids import as_utc, rfc3339, utcnow
from .models import AuditEntry, Tenant, Ticket
from .reglages import CRITICITES_PROTEGEES

SEUIL = 20                            # au-delà : rafale
FENETRE = timedelta(minutes=10)
RAPPEL = timedelta(hours=1)           # pas de second message pour la même règle avant ce délai ; durée du bandeau
IMPORTANCES_PROTEGEES = ("sensible", "vital")
# Dernière annonce lue au journal, par client et règle : évite de relire le journal à chaque ticket d'une rafale.
_annoncees: dict[tuple[str, str], str] = {}


def decouper(dates: list[datetime], seuil: int = SEUIL, fenetre: timedelta = FENETRE) -> list[dict]:
    """Rafales contenues dans une suite de créations : périodes où plus de `seuil` tickets tiennent dans `fenetre`.
    Deux périodes qui se touchent n'en font qu'une."""
    d = sorted(as_utc(x) for x in dates)
    out, i = [], 0
    for j, fin in enumerate(d):
        while fin - d[i] >= fenetre:
            i += 1
        if j - i + 1 > seuil:
            if out and i <= out[-1][1]:
                out[-1][1] = j
            else:
                out.append([i, j])
    return [{"debut": d[a], "fin": d[b], "tickets": b - a + 1} for a, b in out]


def surveiller(db: DbSession, ticket: Ticket, now: datetime) -> tuple[bool, int]:
    """Après la création d'un ticket, sous le verrou du client : (rafale à annoncer maintenant, tickets dans la
    fenêtre). Une rafale qui dure est annoncée de nouveau à chaque RAPPEL : son compte ne redescend pas sous le seuil."""
    if not ticket.rule_id:
        return False, 0
    n = db.scalar(select(func.count()).select_from(Ticket).where(
        Ticket.tenant_id == ticket.tenant_id, Ticket.rule_id == ticket.rule_id, Ticket.created_at > now - FENETRE)) or 0
    if n <= SEUIL:
        return False, n
    cle, depuis = (ticket.tenant_id, ticket.rule_id), rfc3339(now - RAPPEL)
    if _annoncees.get(cle, "") >= depuis:
        return False, n
    deja = db.scalars(select(AuditEntry.ts).where(
        AuditEntry.tenant_id == ticket.tenant_id, AuditEntry.action == "rafale.detectee",
        AuditEntry.object_id == ticket.rule_id, AuditEntry.ts >= depuis).order_by(AuditEntry.seq.desc()).limit(1)).first()
    if deja is None:
        return True, n
    if len(_annoncees) > 1000:
        _annoncees.clear()
    _annoncees[cle] = deja
    return False, n


def protege(ticket: Ticket) -> bool:
    return ticket.criticite_initiale in CRITICITES_PROTEGEES or ticket.importance in IMPORTANCES_PROTEGEES


def annoncer(db: DbSession, settings, tenant: Tenant, ticket: Ticket, n: int) -> list:
    """Inscrit la rafale au journal et met en file le message à l'équipe, si l'astreinte du client est active."""
    from . import astreinte
    audit.record(db, "keryx", "rafale.detectee", "regle", ticket.rule_id, tenant.id,
                 {"tickets": n, "minutes": int(FENETRE.total_seconds() // 60), "dernier": ticket.ref})
    if not tenant.astreinte_active:
        return []
    message = astreinte.message_rafale(settings, tenant, ticket, n, int(FENETRE.total_seconds() // 60))
    ligne = astreinte.queue_client(db, tenant, message, "rafale")
    return [ligne] if ligne is not None else []


def _suites(db: DbSession, tenant_ids: list[str], depuis: datetime):
    """(client, règle, dates de création) des règles qui ont assez de tickets sur la période pour une rafale."""
    cond = (Ticket.tenant_id.in_(tenant_ids), Ticket.created_at >= depuis, Ticket.rule_id.is_not(None))
    for tenant_id, rule_id in db.execute(select(Ticket.tenant_id, Ticket.rule_id).where(*cond)
                                         .group_by(Ticket.tenant_id, Ticket.rule_id)
                                         .having(func.count() > SEUIL)).all():
        lignes = db.execute(select(Ticket.created_at, Ticket.rule_description).where(
            *cond, Ticket.tenant_id == tenant_id, Ticket.rule_id == rule_id).order_by(Ticket.created_at)).all()
        yield tenant_id, rule_id, lignes[-1][1], [x[0] for x in lignes]


def recentes(db: DbSession, tenants: list[Tenant], now: datetime | None = None) -> list[dict]:
    """Rafales dont le dernier ticket a moins d'une heure (bandeau de la console)."""
    now = now or utcnow()
    par_id = {t.id: t for t in tenants}
    if not par_id:
        return []
    out = []
    for tenant_id, rule_id, description, dates in _suites(db, list(par_id), now - RAPPEL - FENETRE):
        t = par_id[tenant_id]
        for r in decouper(dates)[-1:]:
            if r["fin"] >= now - RAPPEL:
                out.append({"client": t.key, "name": t.name, "rule_id": rule_id, "description": description,
                            "debut": rfc3339(r["debut"]), "fin": rfc3339(r["fin"]), "tickets": r["tickets"]})
    return sorted(out, key=lambda x: x["fin"], reverse=True)


def mesurer(db: DbSession, jours: int, now: datetime | None = None) -> list[dict]:
    """Rafales réelles des derniers jours, tous clients (commande « keryx rafales ») : la mesure qui dira si un ticket
    « rafale » vaut d'être construit."""
    now = now or utcnow()
    cles = {i: k for i, k in db.execute(select(Tenant.id, Tenant.key)).all()}
    out = [{"client": cles[tid], "rule_id": rid, **r}
           for tid, rid, _, dates in _suites(db, list(cles), now - timedelta(days=jours)) for r in decouper(dates)]
    return sorted(out, key=lambda x: x["debut"])
