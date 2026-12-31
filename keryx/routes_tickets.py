"""File et fiche des tickets : liste, compteurs, fiche d'un ticket, commentaires et historique plus anciens.

Lecture seulement : chaque route borne sa réponse aux clients du compte [PDIS IV.3.8.g] et à ce que le rôle Client a
le droit de voir (projection client, ADR-0027). Les vues de priorisation de l'équipe sont décrites dans l'ADR-0025.
Les écritures sur un ticket sont dans keryx/routes_traitement.py.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import Depends, HTTPException, Query
from sqlalchemy import and_, case, false, func, or_, select
from sqlalchemy.orm import Session as DbSession

from . import alerte_wazuh, audit, pris, projection, recherche, routes_suivi_client, routes_virustotal, wazuh_context
from .ids import as_utc, rfc3339, utcnow
from .models import (
    SEVERITIES, STATUSES, ActionClient, Attachment, Comment, MesureEndiguement, RawAlert, Reglage, Tenant, Ticket,
    TicketEvent, User,
)
from .sla import state as sla_state
from .severity import DOMMAGES, gravite, propose_dommages
from .workflow import rex_pending


def register(app, ctx) -> None:
    settings, get_db, current_user, commit = ctx.settings, ctx.get_db, ctx.current_user, ctx.commit
    require_role, load_ticket = ctx.require_role, ctx.load_ticket

    def collecteur(db, t: Ticket) -> str | None:
        """Manager Wazuh qui a transmis l'alerte (PDIS IV.2.1.w) : même calcul que la projection client."""
        return projection.collecteur(db, t)

    def proposition(db: DbSession, t: Ticket) -> dict | None:
        """Gravité proposée tant que les dommages ne sont pas qualifiés (ADR-0028) ; rien sur un ticket clos."""
        if t.dommages or t.status not in ("nouveau", "en_evaluation", "en_reponse"):
            return None
        grid = db.get(Tenant, t.tenant_id).severity_grid
        d = propose_dommages(t.criticite_initiale, t.importance, grid)
        return {"dommages": d, "gravite": gravite(d, t.importance, grid), "criticite": t.criticite_initiale} if d else None

    def ticket_summary(t: Ticket, tenants: dict[str, Tenant], users: dict[str, User] | None = None,
                       with_sla: bool = True) -> dict[str, Any]:
        out = _ticket_summary(t, tenants, users)
        if with_sla:  # échéances et politique internes : jamais montrées au client
            out.update(sla_state(t, tenants.get(t.tenant_id)))
            # Plancher TLP du client : la file de l'équipe ne montre le marquage que s'il en diffère.
            out["tlp_plancher"] = tenants[t.tenant_id].tlp_plancher if t.tenant_id in tenants else None
            out["a_approfondir"] = t.approfondir_at is not None        # ADR-0055 : interne, le client voit « En évaluation »
        return out

    def _ticket_summary(t: Ticket, tenants: dict[str, Tenant], users: dict[str, User] | None = None) -> dict[str, Any]:
        return {
            "ref": t.ref, "title": t.title,
            "client": tenants[t.tenant_id].name if t.tenant_id in tenants else None,
            "client_key": tenants[t.tenant_id].key if t.tenant_id in tenants else None,
            "status": t.status, "criticite_initiale": t.criticite_initiale, "gravite": t.gravite,
            "tlp": t.tlp, "mitre": [m["id"] for m in t.mitre], "mitre_source": t.mitre_source,
            "occurrences": t.occurrences, "detected_at": rfc3339(t.detected_at),
            "last_seen_at": rfc3339(t.last_seen_at),
            # Contexte affiché sous le titre dans la file.
            "rule_id": t.rule_id, "agent_name": t.agent_name, "agent_ip": t.agent_ip,
            "titre_client": t.titre_client, "updated_at": rfc3339(t.updated_at),
            "assignee": (users or {}).get(t.assignee_id).display_name if users and t.assignee_id in users else None,
            "rex_en_attente": rex_pending(t.status, t.rex_required), "crisis": t.crisis,
        }

    OPEN_STATUSES = ("nouveau", "en_evaluation", "en_reponse")

    def critical_unassigned_cond():
        """Ticket ouvert, gravité qualifiée ou à défaut criticité initiale Critique, sans assigné."""
        return and_(Ticket.status.in_(OPEN_STATUSES), Ticket.assignee_id.is_(None),
                    func.coalesce(Ticket.gravite, Ticket.criticite_initiale) == "Critique")

    def a_decider_cond():
        """Réponse attendue du client : une mesure d'endiguement proposée à décider ou une action demandée à faire."""
        return or_(Ticket.id.in_(select(MesureEndiguement.ticket_id).where(MesureEndiguement.etat == "proposee")),
                   Ticket.id.in_(select(ActionClient.ticket_id).where(ActionClient.etat == "a_faire")))

    def awaiting_client_cond():
        """Ticket ouvert dont le dernier message visible du client vient de l'équipe : le client n'a pas répondu depuis.
        Un ticket sans aucun message visible du client n'en fait pas partie (rien n'a été demandé au client)."""
        last_author = (select(Comment.author_id)
                       .where(Comment.ticket_id == Ticket.id, projection.visible(Comment))
                       .order_by(Comment.created_at.desc(), Comment.id.desc()).limit(1).correlate(Ticket).scalar_subquery())
        last_role = select(User.role).where(User.id == last_author).scalar_subquery()
        return and_(Ticket.status.in_(OPEN_STATUSES), last_role != "client")

    def approfondir_cond():
        """Ticket ouvert qui attend un examen plus poussé (ADR-0055)."""
        return and_(Ticket.status.in_(OPEN_STATUSES), Ticket.approfondir_at.is_not(None))

    def incomplete_cond():
        """Dossier incomplet : en réponse ou clôturé (avant retour d'expérience), il manque la gravité qualifiée, un
        assigné ou l'un des trois champs de la synthèse (chronologie, mode opératoire, périmètre). Le verdict ne compte
        pas : le passage en réponse l'exige déjà. Les statuts « nouveau » et « en évaluation » en sont exclus, leur
        dossier est en cours de constitution par nature."""
        vide = lambda col: or_(col.is_(None), col == "")  # noqa: E731
        return and_(Ticket.status.in_(("en_reponse", "cloture")),
                    or_(Ticket.dommages.is_(None), Ticket.assignee_id.is_(None), vide(Ticket.chronologie),
                        vide(Ticket.mode_operatoire), vide(Ticket.perimetre)))

    @app.get("/api/v1/tickets")
    def list_tickets(status: str | None = Query(default=None, max_length=200),
                     client: str | None = Query(default=None, max_length=2000),
                     rex_en_attente: bool = False, awaiting_client: bool = False, incomplete: bool = False,
                     critical_unassigned: bool = False, a_decider: bool = False,
                     approfondir: Literal["oui", "non"] | None = None,
                     q: str | None = Query(default=None, max_length=200), assignee: str | None = None,
                     overdue: bool = False, crisis: bool = False, severity: str | None = Query(default=None, max_length=20),
                     criticite: str | None = Query(default=None, max_length=60),
                     regle: str | None = Query(default=None, max_length=64),
                     agent: str | None = Query(default=None, max_length=200),
                     vu_depuis: datetime | None = None, vu_avant: datetime | None = None,
                     sort: str = "created", order: str = "desc",
                     limit: int = 100, offset: int = 0,
                     user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """File des tickets. `status` accepte plusieurs statuts séparés par des virgules (« à qualifier » = nouveau et
        en évaluation) ; `severity` filtre sur la gravité qualifiée ou, à défaut, sur la criticité initiale ; les tris
        `criticite` et `gravite` suivent l'ordre métier Critique > Élevée > Moyenne > Faible, pas l'ordre alphabétique.
        `critical_unassigned`, `awaiting_client` et `incomplete` : vues de priorisation de l'équipe (ADR-0025), refusées
        au client. Tri `echeance` (équipe seulement) : échéance de qualification ou de résolution la plus proche d'abord,
        dépassées en tête, tickets sans échéance (clos) à la fin.
        `approfondir` (équipe seulement, ADR-0055) : « oui », les tickets à approfondir ; « non », tous les autres.
        Filtres de la console (ADR-0050) : `client` et `criticite` (criticité initiale) acceptent plusieurs valeurs séparées
        par des virgules, `regle` et `agent` (nom de la machine) une valeur exacte ; `vu_depuis` et `vu_avant` bornent la
        dernière occurrence (sans fuseau : UTC). Un client hors de la portée du compte ne rend rien."""
        limit, offset = max(1, min(limit, 500)), max(0, offset)
        if user.role == "admin":
            raise HTTPException(403, "Le rôle Admin n'a pas accès au contenu des tickets.")
        if (awaiting_client or incomplete or critical_unassigned or approfondir or sort == "echeance") and user.role == "client":
            raise HTTPException(403, "Ces vues sont réservées à l'équipe du SOC.")
        tenants = {t.id: t for t in user.tenants}
        ids = list(tenants)
        if client:
            cles = {c.strip().upper() for c in client.split(",") if c.strip()}
            ids = [i for i, t in tenants.items() if not cles or t.key in cles]
        # Rang d'une gravité : Faible = 1 … Critique = 4 ; 0 quand elle n'est pas encore fixée (gravité avant qualification).
        rank = lambda col: case({s: i for i, s in enumerate(SEVERITIES, start=1)}, value=col, else_=0)  # noqa: E731
        sort_cols = {"created": Ticket.created_at, "updated": Ticket.updated_at, "last_seen": Ticket.last_seen_at, "detected": Ticket.detected_at,
                     "ref": Ticket.seq, "status": Ticket.status, "occurrences": Ticket.occurrences,
                     "criticite": rank(Ticket.criticite_initiale), "gravite": rank(Ticket.gravite)}
        if (sort not in sort_cols and sort != "echeance") or order not in ("asc", "desc"):
            raise HTTPException(422, f"Tri attendu parmi : {', '.join([*sort_cols, 'echeance'])} ; ordre asc ou desc.")
        if severity and severity not in SEVERITIES:
            raise HTTPException(422, f"Severity attendue parmi : {', '.join(SEVERITIES)}.")
        criticites = [c.strip() for c in (criticite or "").split(",") if c.strip()]
        if any(c not in SEVERITIES for c in criticites):
            raise HTTPException(422, f"Criticality attendue parmi : {', '.join(SEVERITIES)}.")
        col = sort_cols.get(sort, Ticket.created_at)
        query = select(Ticket).where(Ticket.tenant_id.in_(ids)).order_by(col.asc() if order == "asc" else col.desc(),
                                                                       Ticket.id.desc())
        statuses = [s.strip() for s in (status or "").split(",") if s.strip()]
        if statuses:
            query = query.where(Ticket.status.in_(statuses))
        if severity:
            query = query.where(func.coalesce(Ticket.gravite, Ticket.criticite_initiale) == severity)
        if criticites:
            query = query.where(Ticket.criticite_initiale.in_(criticites))
        if regle:
            query = query.where(Ticket.rule_id == regle)
        if agent:
            query = query.where(Ticket.agent_name == agent)
        try:
            vu_depuis, vu_avant = as_utc(vu_depuis), as_utc(vu_avant)
        except OverflowError as exc:                 # an 1 ou 9999 avec un décalage : hors de ce qu'une date peut porter
            raise HTTPException(422, "Date hors des bornes admises.") from exc
        if vu_depuis:
            query = query.where(Ticket.last_seen_at >= vu_depuis)
        if vu_avant:
            query = query.where(Ticket.last_seen_at < vu_avant)
        if rex_en_attente:
            query = query.where(Ticket.status == "cloture", Ticket.rex_required.is_(True))
        if crisis:
            query = query.where(Ticket.crisis.is_(True))
        if critical_unassigned:
            query = query.where(critical_unassigned_cond())
        if a_decider:
            query = query.where(a_decider_cond())
        if awaiting_client:
            query = query.where(awaiting_client_cond())
        if incomplete:
            query = query.where(incomplete_cond())
        if approfondir:
            query = query.where(approfondir_cond() if approfondir == "oui" else Ticket.approfondir_at.is_(None))
        if assignee == "me":
            query = query.where(Ticket.assignee_id == user.id)
        elif assignee == "none":
            query = query.where(Ticket.assignee_id.is_(None))
        elif assignee:
            aid = db.scalar(select(User.id).where(User.username == assignee[:120]))
            query = query.where(Ticket.assignee_id == aid) if aid else query.where(false())
        if q and q.strip():
            # Texte libre ou champ précis (ip:, hote:, agent:, regle:, compte:, hash:, domaine:, ref:) ; alertes brutes et
            # commentaires internes pour l'équipe seulement (keryx/recherche.py).
            cond = recherche.condition(q, equipe=user.role != "client")
            if cond is not None:
                query = query.where(cond)
        if sort == "echeance" or (overdue and user.role != "client"):
            # Échéances calculées par client (cibles propres à chacun) : tri et filtre faits ici, puis la page.
            rows = []
            for t in db.scalars(query).all():
                st = sla_state(t, tenants.get(t.tenant_id))
                if overdue and not st["overdue"]:
                    continue
                dues = [d for d in (st["due_qualification"], st["due_resolution"]) if d]
                rows.append((min(dues) if dues else None, t))
            if sort == "echeance":
                pending = sorted((r for r in rows if r[0]), key=lambda r: r[0], reverse=(order == "desc"))
                rows = pending + [r for r in rows if not r[0]]
            total, tickets = len(rows), [t for _, t in rows[offset:offset + limit]]
        else:
            total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
            tickets = db.scalars(query.limit(limit).offset(offset)).all()
        assignee_ids = {t.assignee_id for t in tickets if t.assignee_id}
        users = {u.id: u for u in db.scalars(select(User).where(User.id.in_(assignee_ids)))} if assignee_ids else {}
        audit.record(db, user.username, "ticket.list", None, None, None, {"count": len(tickets)})
        commit(db)
        items = [ticket_summary(t, tenants, users, with_sla=user.role != "client") for t in tickets]
        if user.role == "client" and tickets:
            # Portail client : ce qui attend sa réponse, ticket par ticket (mesures à décider, actions à faire).
            ids_page = [t.id for t in tickets]
            attente = set(db.scalars(select(MesureEndiguement.ticket_id).where(
                MesureEndiguement.ticket_id.in_(ids_page), MesureEndiguement.etat == "proposee")))
            attente |= set(db.scalars(select(ActionClient.ticket_id).where(
                ActionClient.ticket_id.in_(ids_page), ActionClient.etat == "a_faire")))
            for t, it in zip(tickets, items, strict=True):
                it["a_decider"] = t.id in attente
        return {"items": items,
                "limit": limit, "offset": offset,
                "total": total}

    @app.get("/api/v1/tickets/counts")
    def ticket_counts(client: str | None = Query(default=None, max_length=2000),
                      user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Compteurs de la file pour l'équipe (cartes de synthèse) : tickets par statut, tickets ouverts par gravité
        (qualifiée ou, à défaut, criticité initiale), en retard, retours d'expérience en attente. Mêmes clients que la
        liste [PDIS IV.3.8.g]. Ce ne sont que des nombres : le relevé périodique de la file n'ajoute pas d'entrée au
        journal d'audit ; la lecture de la liste, elle, reste tracée (`ticket.list`)."""
        require_role(user, "analyst", "manager")   # ni l'Admin (aucun accès aux tickets), ni le client (pas d'échéances internes)
        tenants = {t.id: t for t in user.tenants}
        cles = {c.strip().upper() for c in (client or "").split(",") if c.strip()}
        ids = [i for i, t in tenants.items() if not cles or t.key in cles]
        mine = Ticket.tenant_id.in_(ids)
        open_statuses = ("nouveau", "en_evaluation", "en_reponse")
        by_status = dict(db.execute(select(Ticket.status, func.count()).where(mine).group_by(Ticket.status)).all())
        severity = func.coalesce(Ticket.gravite, Ticket.criticite_initiale)
        by_severity = dict(db.execute(select(severity, func.count()).where(mine, Ticket.status.in_(open_statuses))
                                      .group_by(severity)).all())
        rex = db.scalar(select(func.count()).select_from(Ticket).where(mine, Ticket.status == "cloture",
                                                                       Ticket.rex_required.is_(True))) or 0
        overdue = sum(1 for t in db.scalars(select(Ticket).where(mine, Ticket.status.in_(open_statuses)))
                      if sla_state(t, tenants.get(t.tenant_id))["overdue"])
        critical_unassigned = db.scalar(select(func.count()).select_from(Ticket).where(mine, critical_unassigned_cond())) or 0
        awaiting = db.scalar(select(func.count()).select_from(Ticket).where(mine, awaiting_client_cond())) or 0
        incomplete_n = db.scalar(select(func.count()).select_from(Ticket).where(mine, incomplete_cond())) or 0
        approfondir_n = db.scalar(select(func.count()).select_from(Ticket).where(mine, approfondir_cond())) or 0
        a_qualifier = db.scalar(select(func.count()).select_from(Ticket).where(
            mine, Ticket.status.in_(("nouveau", "en_evaluation")), Ticket.approfondir_at.is_(None))) or 0
        return {"total": sum(by_status.values()), "by_status": {s: by_status.get(s, 0) for s in STATUSES},
                "open_by_severity": {s: by_severity.get(s, 0) for s in SEVERITIES},
                "overdue": overdue, "rex_en_attente": rex, "critical_unassigned": critical_unassigned,
                "awaiting_client": awaiting, "incomplete": incomplete_n, "a_approfondir": approfondir_n, "a_qualifier": a_qualifier}

    # Fiche d'un ticket : les commentaires et l'historique les plus récents, les plus anciens à la demande. Un ticket
    # rattache chaque alerte répétée (événement « occurrence ») : son historique peut compter des milliers d'entrées.
    FICHE_COMMENTS, FICHE_EVENTS = 50, 100

    def latest(db: DbSession, model, t: Ticket, is_client: bool, limit: int | None, before: str | None = None,
               sans_occurrences: bool = False):
        """Entrées les plus récentes d'un ticket (commentaires ou événements), du plus ancien au plus récent, et nombre
        d'entrées plus anciennes. `before` : identifiant de la plus ancienne déjà affichée (pagination par curseur,
        stable quand de nouvelles entrées arrivent). Le client ne voit que ce qui lui est destiné."""
        when = Comment.created_at if model is Comment else TicketEvent.ts
        q = select(model).where(model.ticket_id == t.id)
        if is_client:
            q = q.where(projection.visible(model))          # projection client (ADR-0027)
        if sans_occurrences:
            q = q.where(TicketEvent.action != "occurrence")
        if before:
            pivot = db.scalars(q.where(model.id == before[:64])).first()
            if pivot is None:
                raise HTTPException(404, "Entrée inconnue.")
            pivot_at = pivot.created_at if model is Comment else pivot.ts
            q = q.where(or_(when < pivot_at, and_(when == pivot_at, model.id < pivot.id)))
        ordered = q.order_by(when.desc(), model.id.desc())
        rows = list(reversed(db.scalars(ordered if limit is None else ordered.limit(limit)).all()))
        older = 0
        if rows and limit is not None and len(rows) == limit:
            first = rows[0]
            first_at = first.created_at if model is Comment else first.ts
            older = db.scalar(select(func.count()).select_from(
                q.where(or_(when < first_at, and_(when == first_at, model.id < first.id))).subquery()))
        return rows, older

    def comment_views(db: DbSession, comments: list) -> list[dict]:
        ids = {c.author_id for c in comments}
        authors = {u.id: u for u in db.scalars(select(User).where(User.id.in_(ids)))} if ids else {}
        return [{"id": c.id, "author": authors[c.author_id].display_name if c.author_id in authors else "?",
                 "body_html": c.body_html, "visible_client": c.visible_client, "created_at": rfc3339(c.created_at),
                 "source": c.source}
                for c in comments]

    def event_views(events: list) -> list[dict]:
        return [{"id": e.id, "ts": rfc3339(e.ts), "actor": e.actor, "action": e.action, "details": e.details} for e in events]

    @app.get("/api/v1/tickets/{ref}/comments")
    def older_comments(ref: str, before: str = Query(max_length=64), limit: int = FICHE_COMMENTS,
                       user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        t = load_ticket(db, user, ref)
        rows, older = latest(db, Comment, t, user.role == "client", max(1, min(limit, 200)), before)
        return {"items": comment_views(db, rows), "older": older}

    @app.get("/api/v1/tickets/{ref}/events")
    def older_events(ref: str, before: str = Query(max_length=64), limit: int = FICHE_EVENTS,
                     user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        t = load_ticket(db, user, ref)
        rows, older = latest(db, TicketEvent, t, user.role == "client", max(1, min(limit, 200)), before)
        return {"items": event_views(rows), "older": older}

    def reperes(db: DbSession, t: Ticket) -> dict:
        """Repères de la fiche (ADR-0051), chez le même client : tickets récents de la machine, passé de la règle et
        réglages déjà proposés pour elle."""
        machine = None
        if t.agent_name:
            machine = db.scalar(select(func.count()).select_from(Ticket).where(
                Ticket.tenant_id == t.tenant_id, Ticket.agent_name == t.agent_name,
                Ticket.last_seen_at >= utcnow() - timedelta(days=30)))
        total, averes = db.execute(select(func.count(), func.coalesce(func.sum(case(
            (Ticket.verdict == "vrai_positif_avere", 1), else_=0)), 0)).where(
            Ticket.tenant_id == t.tenant_id, Ticket.rule_id == t.rule_id)).one()
        reglages = db.scalars(select(Reglage.ref).where(
            Reglage.tenant_id == t.tenant_id, Reglage.rule_id == t.rule_id, Reglage.statut != "abandonne")
            .order_by(Reglage.seq.desc()).limit(3)).all() if t.rule_id else []
        return {"machine_30j": machine, "regle_tickets": total, "regle_averes": int(averes), "reglages": list(reglages)}

    @app.get("/api/v1/tickets/{ref}/alertes")
    def alerte_brute(ref: str, position: int = Query(default=0, ge=0, le=1_000_000), user: User = Depends(current_user),
                     db: DbSession = Depends(get_db)):
        """Une alerte brute du ticket, telle que reçue, avec son empreinte. `position` : 0 pour la plus ancienne. Pour
        l'équipe seulement : le client ne voit jamais l'alerte brute (ADR-0027, ADR-0051)."""
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        total = db.scalar(select(func.count()).select_from(RawAlert).where(RawAlert.ticket_id == t.id)) or 0
        a = db.scalars(select(RawAlert).where(RawAlert.ticket_id == t.id).order_by(RawAlert.received_at, RawAlert.id)
                       .offset(position).limit(1)).first()
        if a is None:
            raise HTTPException(404, "Aucune raw alert à cette position : elle a pu être purgée par la rétention.")
        audit.record(db, user.username, "ticket.read", "ticket", t.ref, t.tenant_id, {"alerte": a.wazuh_id or a.id})
        commit(db)
        return {"total": total, "position": position, "wazuh_id": a.wazuh_id, "recue_le": rfc3339(a.received_at),
                "sha256": a.sha256, "brut": a.payload}

    @app.get("/api/v1/tickets/{ref}")
    def get_ticket(ref: str, complet: bool = False, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """`complet` : tous les commentaires et tout le registre des actions (rapports imprimables). Les occurrences
        d'alerte (une par alerte répétée, des milliers possibles) n'y sont pas détaillées : `occurrences_resume` en donne le
        nombre, la première et la dernière."""
        t = load_ticket(db, user, ref)
        is_client = user.role == "client"
        comments, comments_older = latest(db, Comment, t, is_client, None if complet else FICHE_COMMENTS)
        events, events_older = latest(db, TicketEvent, t, is_client, None if complet else FICHE_EVENTS,
                                      sans_occurrences=complet)
        occurrences = None
        if complet:
            q = select(func.count(), func.min(TicketEvent.ts), func.max(TicketEvent.ts)).where(
                TicketEvent.ticket_id == t.id, TicketEvent.action == "occurrence")
            if is_client:
                q = q.where(projection.visible(TicketEvent))
            n, premiere, derniere = db.execute(q).one()
            occurrences = {"nombre": n or 0, "premiere": rfc3339(premiere), "derniere": rfc3339(derniere)}
        aq = select(Attachment).where(Attachment.ticket_id == t.id)
        atts = db.scalars((aq.where(projection.visible(Attachment)) if is_client else aq).order_by(Attachment.created_at)).all()
        author_ids = {t.assignee_id} if t.assignee_id else set()
        authors = {u.id: u for u in db.scalars(select(User).where(User.id.in_(author_ids)))} if author_ids else {}
        out = ticket_summary(t, {x.id: x for x in user.tenants}, authors, with_sla=not is_client)
        out.update({
            "body_html": t.body_html, "verdict": t.verdict, "dommages": t.dommages, "importance": t.importance,
            "impact": t.impact, "risque": t.risque, "rex_required": t.rex_required,
            # niveau : celui de l'alerte tel que Wazuh l'a donné (nombre en 4.x, mot en 5 ; ADR-0047).
            "rule": {"id": t.rule_id, "level": t.rule_level, "niveau": t.rule_niveau or (str(t.rule_level) if t.rule_level is not None else None),
                     "format": t.format_alerte or "4", "description": t.rule_description, "groups": t.rule_groups,
                     "version": t.rule_version},
            "niveau_classification": t.niveau_classification, "collecteur": collecteur(db, t),
            **routes_suivi_client.vue_suivi(db, t),
            "mesures": pris.mesures(db, t),          # endiguement (PRIS VI.5.4) : le client les voit et les décide
            "agent": {"id": t.agent_id, "name": t.agent_name, "ip": t.agent_ip},
            "mitre_detail": t.mitre, "classification": t.classification,
            "isi": t.isi if not is_client else None,
            "attachment_max_mb": db.get(Tenant, t.tenant_id).max_attachment_mb or 20,
            "severity_hint": {d: gravite(d, t.importance, db.get(Tenant, t.tenant_id).severity_grid) for d in DOMMAGES}
            if not is_client else None,
            "proposition": proposition(db, t) if not is_client else None,
            "comments": comment_views(db, comments), "comments_older": comments_older,
            "events": event_views(events), "events_older": events_older,
            **({"occurrences_resume": occurrences} if complet else {}),
            "attachments": [ctx.attachment_view(a) for a in atts],
        })
        if not is_client:
            # Identifiant de l'assigné (le nom affiché n'est pas unique) : sert au sélecteur d'affectation de l'équipe.
            assignee = authors.get(t.assignee_id) if t.assignee_id else None
            out["assignee_username"] = assignee.username if assignee else None
            out["assignee_active"] = bool(assignee and assignee.active)
            out["raw_alerts"] = len(db.scalars(select(RawAlert.id).where(RawAlert.ticket_id == t.id)).all())
            # Horloges (ADR-0028) : « détecté » vient du manager Wazuh, « reçu » de l'horloge de Keryx. Un délai négatif
            # veut dire que l'horloge du manager est en avance sur celle de Keryx.
            out["received_at"] = rfc3339(t.created_at)
            out["approfondir"] = ({"depuis": rfc3339(t.approfondir_at), "par": t.approfondir_par, "note": t.approfondir_note}
                                  if t.approfondir_at else None)
            out["tlp_plancher"] = db.get(Tenant, t.tenant_id).tlp_plancher     # politique du client (ADR-0033)
            out["pris"] = t.pris or {}                 # réponse aux incidents (PRIS), pour l'équipe seulement
            # Acquittement (ADR-0032) : délai depuis la détection Wazuh jusqu'à la première action humaine.
            out["acquitted_at"] = rfc3339(t.acquitted_at)
            out["acquitted_by"] = t.acquitted_by
            out["acquittement_s"] = (int((as_utc(t.acquitted_at) - as_utc(t.detected_at)).total_seconds())
                                     if t.acquitted_at else None)
            out["reception_delay_s"] = int((as_utc(t.created_at) - as_utc(t.detected_at)).total_seconds())
            out["synthese"] = {"compromission_initiale": rfc3339(t.compromission_initiale),
                               "chronologie": t.chronologie, "mode_operatoire": t.mode_operatoire,
                               "perimetre": t.perimetre, "rex_html": t.rex_html}
            # Contexte Wazuh (ADR-0021) : lien vers l'alerte et lecture de l'indexeur, pour l'équipe seulement. La clé
            # est absente pour le client, et absente pour tous tant que rien n'est réglé pour ce client.
            tenant_t = db.get(Tenant, t.tenant_id)
            wazuh = wazuh_context.ticket_view(db, t, tenant_t)
            if wazuh:
                out["wazuh"] = wazuh
            # Identifiant Wazuh de l'alerte d'origine et état du lien, montrés dans les détails de l'alerte : sans
            # réglage, l'équipe voit où le lien se règle au lieu de ne rien voir.
            alert_id, _, origine = wazuh_context.origin_alert(db, t)
            out["wazuh_alerte"] = {"id": alert_id, "lien_regle": bool(tenant_t.wazuh_dashboard_url)}
            # Faits lus dans l'alerte d'origine ; absents (None) quand la rétention l'a purgée. La description n'est
            # montrée en plus que si l'équipe l'a modifiée : celle de l'ingestion répète l'alerte (ADR-0051).
            out["alerte"] = alerte_wazuh.faits(origine) if origine else None
            out["description_modifiee"] = db.scalar(select(TicketEvent.id).where(
                TicketEvent.ticket_id == t.id, TicketEvent.action == "description").limit(1)) is not None
            out["reperes"] = reperes(db, t)
            # Recherches VirusTotal déjà faites sur ce ticket (ADR-0022) : pour l'équipe seulement. La clé est absente
            # pour le client, et absente pour tous quand la fonction est coupée sur l'instance.
            if settings.virustotal_enabled:
                out["virustotal"] = routes_virustotal.ticket_view(db, t)
        audit.record(db, user.username, "ticket.read", "ticket", t.ref, t.tenant_id)
        commit(db)
        return out

    ctx.ticket_summary = ticket_summary      # gardé dans le contexte, comme avant le découpage
