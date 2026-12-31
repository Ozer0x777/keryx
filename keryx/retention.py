"""Rétention des alertes brutes [PDIS IV.2.2.w : 6 mois minimum ; ISM Wazuh : 12 mois].
Un client dont le contexte se conserve toute la prestation (PDIS IV.5.3.6, réglage par défaut) n'est jamais purgé.

Seules les alertes brutes de tickets CLOS plus anciennes que la durée du client sont supprimées. Le ticket, son
registre des actions et ses pièces (dont la destruction suit le cycle de vie tracé, PRIS VI.2.4) sont conservés.
Chaque purge est inscrite dans le journal d'audit avec le nombre d'alertes supprimées et la date limite.

Analyse automatique (ADR-0039) : le texte envoyé au modèle (`analyses_llm.prompt`) et les logs collés par l'équipe
(`logs_analyse.contenu`) recopient le contenu des alertes. Ils suivent la même règle, pour les mêmes tickets : leur
texte est remplacé par une mention. La ligne reste (version, modèle, durée, nom et empreinte du log), ainsi que
l'empreinte du texte envoyé, déjà inscrite au journal d'audit.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session as DbSession

from . import audit, serveurs
from .config import MIN_RETENTION_MONTHS, Settings
from .models import (TERMINAL_STATUSES, AlerteAAttribuer, AlerteEcartee, AnalyseLlm, LogAnalyse, Observable, RawAlert,
                     ServeurPartage, SystemSetting, Tenant, Ticket)

SETTING_KEY = "retention_months"
MENTION_PURGE = "[contenu retiré à l'échéance de la durée de conservation des raw alerts]"


def default_months(db: DbSession, settings: Settings) -> tuple[int, str]:
    """Durée par défaut des clients sans valeur propre, et sa provenance : réglage Admin > variable d'environnement > minimum."""
    row = db.get(SystemSetting, SETTING_KEY)
    if row is not None:
        return max(MIN_RETENTION_MONTHS, int(row.value.get("months", MIN_RETENTION_MONTHS))), "reglage"
    if os.environ.get("KERYX_RETENTION_MONTHS"):
        return settings.retention_months, "environnement"
    return MIN_RETENTION_MONTHS, "defaut"


def run(db: DbSession, settings: Settings, now: datetime, actor: str, dry_run: bool = True) -> list[dict]:
    report = []
    default, _ = default_months(db, settings)
    for tenant in db.scalars(select(Tenant).order_by(Tenant.key)).all():
        if tenant.conserver_contexte:
            report.append({"client": tenant.key, "months": None, "before": None, "alerts": 0, "prompts": 0, "logs": 0,
                           "conserve": True})
            continue
        months = max(MIN_RETENTION_MONTHS, tenant.retention_months or default)
        cutoff = now - timedelta(days=30 * months)
        ids = select(Ticket.id).where(Ticket.tenant_id == tenant.id, Ticket.status.in_(TERMINAL_STATUSES),
                                      Ticket.closed_at.is_not(None), Ticket.closed_at < cutoff)
        cond = (RawAlert.tenant_id == tenant.id, RawAlert.ticket_id.in_(ids), RawAlert.received_at < cutoff)
        count = db.scalar(select(func.count()).select_from(RawAlert).where(*cond)) or 0
        # Copies du contenu des alertes gardées par l'analyse automatique, pour les mêmes tickets. Comptées à part des
        # alertes : un ticket dont les alertes sont déjà parties (purge antérieure) est traité aussi.
        c_prompts = (AnalyseLlm.tenant_id == tenant.id, AnalyseLlm.ticket_id.in_(ids), AnalyseLlm.created_at < cutoff,
                     AnalyseLlm.prompt.is_not(None), AnalyseLlm.prompt != MENTION_PURGE)
        c_logs = (LogAnalyse.tenant_id == tenant.id, LogAnalyse.ticket_id.in_(ids), LogAnalyse.created_at < cutoff,
                  LogAnalyse.contenu != MENTION_PURGE)
        # Alertes écartées par une exception de Keryx (ADR-0040, lot 6) : même durée qu'une alerte brute.
        c_ecartees = (AlerteEcartee.tenant_id == tenant.id, AlerteEcartee.received_at < cutoff)
        ecartees = db.scalar(select(func.count()).select_from(AlerteEcartee).where(*c_ecartees)) or 0
        prompts = db.scalar(select(func.count()).select_from(AnalyseLlm).where(*c_prompts)) or 0
        logs = db.scalar(select(func.count()).select_from(LogAnalyse).where(*c_logs)) or 0
        if (count or prompts or logs or ecartees) and not dry_run:
            if ecartees:
                db.execute(delete(AlerteEcartee).where(*c_ecartees))
            if count:
                db.execute(delete(RawAlert).where(*cond))
                # Les éléments relevés dans ces alertes suivent la même durée.
                db.execute(delete(Observable).where(Observable.tenant_id == tenant.id, Observable.ticket_id.in_(ids))
                           .execution_options(synchronize_session=False))
            if prompts:
                db.execute(update(AnalyseLlm).where(*c_prompts).values(prompt=MENTION_PURGE)
                           .execution_options(synchronize_session=False))
            if logs:
                db.execute(update(LogAnalyse).where(*c_logs).values(contenu=MENTION_PURGE)
                           .execution_options(synchronize_session=False))
            audit.record(db, actor, "retention.purge", "tenant", tenant.key, tenant.id,
                         {"alertes_supprimees": count, "avant_le": cutoff.date().isoformat(), "mois": months,
                          **({"alertes_ecartees_supprimees": ecartees} if ecartees else {}),
                          **({"textes_envoyes_au_modele_effaces": prompts, "logs_ajoutes_effaces": logs}
                             if prompts or logs else {})})
        report.append({"client": tenant.key, "months": months, "before": cutoff.date().isoformat(), "alerts": count,
                       "prompts": prompts, "logs": logs, "ecartees": ecartees, "conserve": False})
    n = purger_a_attribuer(db, default, now, actor, dry_run)
    if n:
        report.append({"client": "(serveur partagé)", "months": None, "before": None, "alerts": 0, "prompts": 0, "logs": 0,
                       "ecartees": n, "conserve": False})
    return report


def purger_a_attribuer(db: DbSession, default: int, now: datetime, actor: str, dry_run: bool) -> int:
    """Alertes écartées d'un serveur partagé (ADR-0056) : la durée la plus longue des clients à qui elles pouvaient être ;
    jamais si l'un d'eux garde son contexte toute la prestation. Celles qui attendent un manager ne sont jamais purgées."""
    A, total = AlerteAAttribuer, 0
    durees = {t.id: None if t.conserver_contexte else max(MIN_RETENTION_MONTHS, t.retention_months or default)
              for t in db.scalars(select(Tenant))}
    for s in db.scalars(select(ServeurPartage)).all():
        mois = [durees[t.id] for t in serveurs.concernes(db, s)]
        if None in mois:
            continue
        cutoff = now - timedelta(days=30 * max(mois, default=default))
        cond = (A.serveur_id == s.id, A.ecartee_at.is_not(None), A.received_at < cutoff)
        n = db.scalar(select(func.count()).select_from(A).where(*cond)) or 0
        if n and not dry_run:
            db.execute(delete(A).where(*cond))
            audit.record(db, actor, "retention.purge", "serveur", None, None,
                         {"alertes_ecartees_supprimees": n, "avant_le": cutoff.date().isoformat()})
        total += n
    return total
