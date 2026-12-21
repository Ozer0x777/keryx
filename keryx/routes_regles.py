"""Catalogue des règles de détection Wazuh par client et indicateurs par règle (ADR-0040).

[PDIS IV.2.1.i liste des règles par client ; IV.5.1.e règles les plus déclenchées ; IV.3.8.g cloisonnement] Réservé
à l'équipe (analyste, manager), sur ses seuls clients : un client hors périmètre reçoit la même réponse qu'un client
inexistant. L'Admin et le Client n'y ont pas accès. Keryx n'agit pas sur Wazuh (ADR-0030).
"""
from __future__ import annotations

from datetime import timedelta

from fastapi import Depends, HTTPException, Path, Query
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import regles
from .ids import rfc3339, utcnow
from .models import RegleClient, Ticket, User

REGLE = r"^[A-Za-z0-9_.-]{1,32}$"     # même forme que la criticité imposée par règle (routes_politique.py)
MAX_TICKETS_DETAIL = 50


def register(app, ctx) -> None:
    get_db, current_user, require_role = ctx.get_db, ctx.current_user, ctx.require_role

    def perimetre(user: User, client: str | None) -> dict:
        tenants = {t.id: t for t in user.tenants}
        if client:
            tenants = {i: t for i, t in tenants.items() if t.key == client.upper()}
            if not tenants:
                raise HTTPException(404, "Client inconnu.")
        return tenants

    @app.get("/api/v1/regles")
    def liste(client: str | None = Query(default=None, max_length=16), q: str | None = Query(default=None, max_length=200),
              fenetre: int = Query(default=regles.FENETRE_DEFAUT_J, ge=1, le=366), tri: str = Query(default="fp"),
              limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0),
              user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Règles vues chez les clients de l'équipe, avec leurs indicateurs sur les `fenetre` derniers jours."""
        require_role(user, "analyst", "manager")
        if tri not in regles.TRIS:
            raise HTTPException(422, f"Tri attendu parmi : {', '.join(regles.TRIS)}.")
        tenants = perimetre(user, client)
        end = utcnow()
        items = regles.catalogue(db, tenants, end - timedelta(days=fenetre), end)
        if q:
            m = q.strip().lower()
            items = [x for x in items if m in x["rule_id"].lower() or m in (x["description"] or "").lower()
                     or any(m == g.lower() for g in x["groupes"])]
        items = regles.trier(items, tri)
        return {"fenetre_jours": fenetre, "depuis": rfc3339(end - timedelta(days=fenetre)), "jusqu_a": rfc3339(end),
                "total": len(items), "items": items[offset:offset + limit]}

    @app.get("/api/v1/regles/{client}/{rule_id}")
    def detail(client: str = Path(max_length=16), rule_id: str = Path(pattern=REGLE),
               fenetre: int = Query(default=regles.FENETRE_DEFAUT_J, ge=1, le=366),
               user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Une règle chez un client : indicateurs, répartition par agent sur la fenêtre, tickets les plus récents."""
        require_role(user, "analyst", "manager")
        tenants = perimetre(user, client)
        (tid, tenant), = tenants.items()
        r = db.scalars(select(RegleClient).where(RegleClient.tenant_id == tid, RegleClient.rule_id == rule_id)).first()
        end = utcnow()
        start = end - timedelta(days=fenetre)
        ind = regles.indicateurs(db, tenants, start, end, rule_id).get((tid, rule_id))
        recents = db.scalars(select(Ticket).where(Ticket.tenant_id == tid, Ticket.rule_id == rule_id)
                             .order_by(Ticket.created_at.desc()).limit(MAX_TICKETS_DETAIL)).all()
        if r is None and not recents:
            raise HTTPException(404, "Règle inconnue pour ce client.")
        agents: dict[str, dict] = {}
        for nom, verdict in db.execute(select(Ticket.agent_name, Ticket.verdict).where(
                Ticket.tenant_id == tid, Ticket.rule_id == rule_id, Ticket.created_at >= start, Ticket.created_at < end)):
            a = agents.setdefault(nom or "", {"agent": nom or "", "tickets": 0, "faux_positifs": 0, "vrais_positifs": 0})
            a["tickets"] += 1
            a["faux_positifs"] += verdict == "faux_positif"
            a["vrais_positifs"] += verdict in regles.VRAIS_POSITIFS
        return {**regles.vue(tenant, rule_id, r, ind), "fenetre_jours": fenetre,
                "agents": sorted(agents.values(), key=lambda a: (-a["tickets"], a["agent"])),
                "tickets_recents": [{"ref": t.ref, "titre": t.title, "statut": t.status, "verdict": t.verdict,
                                     "criticite": t.gravite or t.criticite_initiale, "agent": t.agent_name,
                                     "cree_le": rfc3339(t.created_at)} for t in recents]}
