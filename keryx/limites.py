"""Débit d'ingestion par client (ADR-0048, lot 7) : limite, part réservée, limitation qui dure.

La limite est celle du client, toutes ses clés d'API confondues. Quand elle est atteinte, les alertes de criticité Élevée
ou Critique et le battement de cœur gardent une part réservée, bornée elle aussi : les exempter sans limite permettrait à
une clé volée d'inonder Keryx. Une alerte refusée reçoit 429 [RFC 6585] ; le rattrapage dans l'indexeur (ADR-0049) la
reprend plus tard s'il est réglé pour ce client.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import case, or_, select, update
from sqlalchemy.orm import Session as DbSession

from . import alerte_wazuh, astreinte, audit
from .config import Settings
from .ids import as_utc, rfc3339, utcnow
from .models import Notification, Tenant
from .reglages import CRITICITES_PROTEGEES
from .severity import criticite_initiale, criticite_wazuh5

LIMITE_MIN = 60                       # par minute : en dessous, un manager ordinaire serait coupé
ECRITURE = timedelta(seconds=10)      # une limitation en cours n'écrit pas la ligne du client à chaque refus
COUPURE = timedelta(minutes=2)        # sans refus pendant ce temps : la limitation est finie
DUREE_ALERTE = timedelta(minutes=5)   # l'équipe est prévenue d'une limitation qui dure
RAPPEL = timedelta(hours=1)
BANDEAU = timedelta(minutes=10)       # après le dernier refus


def limite(settings: Settings, tenant: Tenant) -> int:
    return min(tenant.ingestion_limite or settings.ingest_client_limit, settings.ingest_client_limit_max)


def prioritaire(settings: Settings, tenant: Tenant, alerte) -> bool:
    """Alerte admise dans la part réservée. Une alerte illisible ne l'est pas : l'ingestion la refusera."""
    try:
        a = alerte_wazuh.lire(alerte)
    except alerte_wazuh.AlertRejected:
        return False
    if a.battement:
        return True
    crit = (criticite_wazuh5(a.niveau_origine, settings.min_niveau_wazuh5) if a.format == alerte_wazuh.FORMAT_5
            else criticite_initiale(a.niveau))
    return crit is not None and (tenant.criticite_regles or {}).get(a.rule_id, crit) in CRITICITES_PROTEGEES


def noter_refus(db: DbSession, tenant_id: str, now: datetime | None = None) -> None:
    now = now or utcnow()
    reprise = or_(Tenant.limitation_at.is_(None), Tenant.limitation_at < now - COUPURE)
    db.execute(update(Tenant).where(Tenant.id == tenant_id,
                                    or_(Tenant.limitation_at.is_(None), Tenant.limitation_at < now - ECRITURE))
               .values(limitation_depuis=case((reprise, now), else_=Tenant.limitation_depuis), limitation_at=now)
               .execution_options(synchronize_session=False))
    db.commit()


def signaler(db: DbSession, settings: Settings, now: datetime) -> list[Notification]:
    """Tâche de fond : une limitation qui dure depuis cinq minutes est inscrite au journal et annoncée à l'équipe, une
    fois par heure et par client."""
    out = []
    attente = or_(Tenant.limitation_annoncee_at.is_(None), Tenant.limitation_annoncee_at <= now - RAPPEL)
    for t in db.scalars(select(Tenant).where(Tenant.limitation_at >= now - COUPURE,
                                             Tenant.limitation_depuis <= now - DUREE_ALERTE, attente)
                        .execution_options(populate_existing=True)).all():
        if not db.execute(update(Tenant).where(Tenant.id == t.id, attente).values(limitation_annoncee_at=now)
                          .execution_options(synchronize_session=False)).rowcount:
            continue                  # une autre instance l'a annoncée
        minutes = int((now - as_utc(t.limitation_depuis)).total_seconds() // 60)
        audit.record(db, "keryx", "ingestion.limitee", "tenant", t.key, t.id,
                     {"depuis": rfc3339(t.limitation_depuis), "minutes": minutes, "limite": limite(settings, t)})
        if t.astreinte_active:
            n = astreinte.queue_client(db, t, astreinte.message_limitation(settings, t, minutes, limite(settings, t)), "limitation")
            if n is not None:
                out.append(n)
    return out


def en_cours(settings: Settings, tenants: list[Tenant], now: datetime | None = None) -> list[dict]:
    """Limitations à montrer dans le bandeau de la console."""
    now = now or utcnow()
    return [{"client": t.key, "name": t.name, "depuis": rfc3339(t.limitation_depuis), "limite": limite(settings, t)}
            for t in sorted(tenants, key=lambda t: t.key)
            if t.limitation_at and as_utc(t.limitation_at) >= now - BANDEAU
            and as_utc(t.limitation_at) - as_utc(t.limitation_depuis) >= DUREE_ALERTE]
