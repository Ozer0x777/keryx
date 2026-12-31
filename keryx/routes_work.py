"""Confort de travail de l'analyste : liens entre tickets, fusion, modèles, notifications, filtres, affectation en masse.

[ISO/IEC 27035 : regrouper les incidents liés ; PDIS IV.2.1.e, r, s : échéances ; PDIS IV.2.3.g : une notification
ne contient jamais de détail de l'incident, ici seulement la référence et la nature de l'événement.]
"""
from __future__ import annotations

import logging

from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import case, delete, func, select, update
from sqlalchemy.orm import Session as DbSession

from . import audit, inbox, observables, rafales, recherche, reglages, sla, wazuh_context
from .db import verrouiller_ligne
from .ids import rfc3339, utcnow
from .inbox import ROLES_EQUIPE
from .models import (INBOX_KINDS_A_FAIRE, INBOX_KINDS_CLIENT, INBOX_KINDS_EQUIPE, LINK_KINDS, TERMINAL_STATUSES, Comment, InboxItem,
                     RawAlert, SavedFilter, Template, Ticket, TicketEvent, TicketLink, User)
from .routes_traitement import MIN_REASON
from .sanitize import clean_html

log = logging.getLogger("keryx")


class LinkIn(BaseModel):
    ref: str = Field(max_length=32)
    kind: str
    # Lien parent : « enfant_de » (ce ticket est un enfant de `ref`, par défaut) ou « parent_de » (il en est le parent).
    sens: str | None = Field(default=None, max_length=16)


class MergeIn(BaseModel):
    into: str = Field(max_length=32)
    reason: str = Field(min_length=3, max_length=500)


class TemplateIn(BaseModel):
    kind: str
    name: str = Field(min_length=1, max_length=120)
    body_html: str = Field(max_length=50_000)
    client: str | None = Field(default=None, max_length=16)


class FilterIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    params: dict = Field(default_factory=dict)


class BulkAssignIn(BaseModel):
    refs: list[str] = Field(min_length=1, max_length=200)
    username: str | None = Field(default=None, max_length=120)


class ClotureLotIn(BaseModel):
    refs: list[str] = Field(min_length=1, max_length=200)
    reason: str = Field(max_length=1000)


class ReadIn(BaseModel):
    ids: list[str] | None = Field(default=None, max_length=200)
    lu: bool = True


class SuppressionIn(BaseModel):
    ids: list[str] | None = Field(default=None, max_length=200)
    lues: bool = False


class AnnulationIn(BaseModel):
    ids: list[str] = Field(max_length=10000)


class PrefsIn(BaseModel):
    prefs: dict[str, bool]


FILTER_KEYS = {"status", "client", "rex_en_attente", "q", "assignee", "overdue", "severity", "sort", "order", "criticite", "regle",
               "agent", "periode", "du", "au", "critical_unassigned", "awaiting_client", "incomplete", "approfondir", "groupe"}


def verrouiller_tickets(db: DbSession, tickets: list[Ticket]) -> set[str]:
    """Verrou de ligne de plusieurs tickets, toujours par identifiant croissant, quel que soit l'ordre de la demande :
    deux écritures croisées (fusion de A vers B et de B vers A, affectations en masse) attendent l'une après l'autre au
    lieu de s'interbloquer sous PostgreSQL (ADR-0002). Les tickets sont relus : les contrôles qui suivent portent sur
    leur état sous verrou. Renvoie les identifiants des tickets supprimés entre-temps."""
    return {ident for ident in sorted({t.id for t in tickets}) if verrouiller_ligne(db, Ticket, ident) is None}


def register(app, ctx) -> None:
    get_db, current_user, require_role, commit = ctx.get_db, ctx.current_user, ctx.require_role, ctx.commit
    load_ticket, require_open, event = ctx.load_ticket, ctx.require_open, ctx.event

    def staff(user: User) -> None:
        require_role(user, "analyst", "manager")

    def en_lot(db: DbSession, user: User, refs: list[str], action) -> list[dict]:
        """Applique `action` à chaque ticket. Cloisonnement d'abord, sans verrou (un refus est tracé et validé tout de
        suite) ; puis les lignes verrouillées dans un ordre stable et relues ; les contrôles et l'action viennent après,
        dans l'ordre de la demande."""
        charges: dict[str, Ticket | HTTPException] = {}
        for r in dict.fromkeys(refs):
            try:
                charges[r] = load_ticket(db, user, r, verrou=False)
            except HTTPException as exc:
                charges[r] = exc
        disparus = verrouiller_tickets(db, [x for x in charges.values() if isinstance(x, Ticket)])
        results = []
        for r, t in charges.items():
            try:
                if isinstance(t, HTTPException):
                    raise t
                if t.id in disparus:
                    raise HTTPException(404, "Ticket introuvable.")
                action(t)
                results.append({"ref": t.ref, "ok": True})
            except HTTPException as exc:
                results.append({"ref": r[:32], "ok": False, "error": str(exc.detail)})
        return results

    # ---------------------------------------------------------------- liens et fusion
    def link_views(db: DbSession, t: Ticket) -> list[dict]:
        rows = db.scalars(select(TicketLink).where((TicketLink.ticket_id == t.id) | (TicketLink.other_id == t.id))).all()
        out = []
        for ln in rows:
            outgoing = ln.ticket_id == t.id
            other = db.get(Ticket, ln.other_id if outgoing else ln.ticket_id)
            # Le parent vu de l'enfant s'appelle « parent » ; vu du parent, c'est un « enfant ».
            kind = ln.kind if outgoing or ln.kind != "parent" else "enfant"
            if ln.kind == "doublon" and not outgoing:
                kind = "doublon_de_celui-ci"
            out.append({"id": ln.id, "kind": kind, "ref": other.ref, "title": other.title, "status": other.status})
        return out

    @app.get("/api/v1/tickets/{ref}/links")
    def links_list(ref: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        # Pas d'entrée d'audit propre : cette liste (référence, titre, statut de tickets du même client) est chargée avec
        # chaque affichage du ticket, déjà tracé par « ticket.read » ; un refus d'accès reste tracé par load_ticket.
        staff(user)
        return {"items": link_views(db, load_ticket(db, user, ref))}

    @app.post("/api/v1/tickets/{ref}/links", status_code=201)
    def links_add(ref: str, body: LinkIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        staff(user)
        t = load_ticket(db, user, ref)
        if body.kind not in LINK_KINDS:
            raise HTTPException(422, f"Type de lien attendu parmi : {', '.join(LINK_KINDS)}.")
        other = load_ticket(db, user, body.ref)  # cloisonnement : un ticket d'un autre client reste introuvable
        if other.id == t.id:
            raise HTTPException(422, "Un ticket ne peut pas être lié à lui-même.")
        if other.tenant_id != t.tenant_id:
            raise HTTPException(422, "Seuls des tickets du même client peuvent être liés.")
        dup = db.scalars(select(TicketLink).where(
            ((TicketLink.ticket_id == t.id) & (TicketLink.other_id == other.id))
            | ((TicketLink.ticket_id == other.id) & (TicketLink.other_id == t.id)))).first()
        if dup:
            raise HTTPException(409, "Ces tickets sont déjà liés.")
        if body.sens not in (None, "enfant_de", "parent_de"):
            raise HTTPException(422, "Sens attendu : enfant_de ou parent_de.")
        # Le lien est rangé « enfant → parent » : « parent_de » le range depuis l'autre ticket.
        child, parent = (other, t) if body.kind == "parent" and body.sens == "parent_de" else (t, other)
        db.add(TicketLink(tenant_id=t.tenant_id, ticket_id=child.id, other_id=parent.id, kind=body.kind,
                          created_by=user.username))
        event(db, t, user, "lien", {"avec": other.ref, "type": body.kind, **({"sens": body.sens} if body.sens else {})})
        event(db, other, user, "lien", {"avec": t.ref, "type": body.kind})   # le lien est au registre des deux tickets
        commit(db)
        return {"items": link_views(db, t)}

    @app.get("/api/v1/tickets/{ref}/links/search")
    def links_search(ref: str, q: str = Query(min_length=1, max_length=200), user: User = Depends(current_user),
                     db: DbSession = Depends(get_db)):
        """Tickets du même client à lier : texte libre ou champ précis (keryx/recherche.py), avec l'endroit où la valeur a
        été trouvée. Jamais un autre client : un lien ne relie que des tickets du même client."""
        staff(user)
        t = load_ticket(db, user, ref)
        cond = recherche.condition(q, equipe=True)
        if cond is None:
            return {"items": []}
        lies = {x["ref"] for x in link_views(db, t)}
        rows = db.scalars(select(Ticket).where(Ticket.tenant_id == t.tenant_id, Ticket.id != t.id, cond)
                          .order_by(Ticket.seq.desc()).limit(20)).all()
        audit.record(db, user.username, "ticket.link_search", "ticket", t.ref, t.tenant_id, {"resultats": len(rows)})
        commit(db)
        return {"items": [{"ref": x.ref, "title": x.title, "status": x.status, "criticite_initiale": x.criticite_initiale,
                           "gravite": x.gravite, "detected_at": rfc3339(x.detected_at), "deja_lie": x.ref in lies,
                           "trouve": recherche.ou_trouve(db, x, q, equipe=True)} for x in rows]}

    @app.get("/api/v1/recherche")
    def rechercher(q: str = Query(min_length=2, max_length=200), user: User = Depends(current_user),
                   db: DbSession = Depends(get_db)):
        """Palette Ctrl+K (ADR-0052) : tickets des clients de l'appelant, avec l'endroit où la valeur a été trouvée,
        valeurs relevées que la saisie désigne, et recherche de la première dans le tableau de bord Wazuh des clients
        trouvés quand l'Admin en a réglé le lien. L'audit garde le nombre de résultats, pas la saisie."""
        staff(user)
        tenants = {t.id: t for t in user.tenants}
        champ, texte = recherche.analyser(q)
        if not texte or not tenants:
            return {"items": [], "valeurs": [], "wazuh": []}
        # Les alertes brutes ne sont lues que si le reste ne trouve rien : sous Row-Level Security, aucun index de texte
        # ne peut servir (ADR-0052, complément du 30/12/2026). La file, elle, cherche toujours partout.
        rows = []
        for alertes in (False, True) if champ is None else (True,):
            cond = recherche.condition(q, equipe=True, alertes=alertes)
            rows = db.scalars(select(Ticket).where(Ticket.tenant_id.in_(list(tenants)), cond)
                              .order_by(case((Ticket.ref == q.strip().upper(), 0), else_=1), Ticket.last_seen_at.desc(),
                                        Ticket.id.desc()).limit(6)).all()
            if rows:
                break
        valeurs = recherche.valeurs(db, list(tenants), q)
        # Valeur prise chez chaque client : celle d'un client n'est jamais envoyée au Wazuh d'un autre [PDIS IV.3.8.g].
        liens: dict[str, str] = {}
        for tid in dict.fromkeys(x.tenant_id for x in rows):
            for v in recherche.valeurs(db, [tid], q, 1) if tenants[tid].wazuh_recherche_url else []:
                url = wazuh_context.search_link(tenants[tid].wazuh_recherche_url, v["value"])
                if url:
                    liens.setdefault(url, tenants[tid].key)
        audit.record(db, user.username, "ticket.search", None, None, None, {"resultats": len(rows)})
        commit(db)
        return {"items": [{"ref": x.ref, "title": x.title, "agent_name": x.agent_name, "status": x.status,
                           "trouve": recherche.ou_trouve(db, x, q, equipe=True)} for x in rows],
                "valeurs": valeurs, "wazuh": [{"client": c, "url": u} for u, c in liens.items()]}

    @app.get("/api/v1/tickets/{ref}/links/suggestions")
    def links_suggestions(ref: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Tickets « peut-être liés » : ceux du même client qui partagent une valeur relevée (IP, compte, empreinte…),
        hors tickets déjà liés. Pas d'entrée d'audit propre : chargé avec la fiche, déjà tracée (« ticket.read »)."""
        staff(user)
        t = load_ticket(db, user, ref)
        refs_lies = [x["ref"] for x in link_views(db, t)]
        lies = set(db.scalars(select(Ticket.id).where(Ticket.ref.in_(refs_lies)))) if refs_lies else set()
        return {"items": recherche.suggestions(db, t, lies)}

    @app.delete("/api/v1/tickets/{ref}/links/{link_id}")
    def links_delete(ref: str, link_id: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        staff(user)
        t = load_ticket(db, user, ref)
        ln = db.get(TicketLink, link_id[:36])
        if ln is None or t.id not in (ln.ticket_id, ln.other_id):
            raise HTTPException(404, "Lien introuvable.")
        db.delete(ln)
        event(db, t, user, "lien_supprime", {"type": ln.kind})
        commit(db)
        return {"items": link_views(db, t)}

    @app.post("/api/v1/tickets/{ref}/merge")
    def merge(ref: str, body: MergeIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Fusion manuelle : ce ticket est un doublon de l'autre. Les alertes brutes et les commentaires sont
        rattachés au ticket conservé, ce ticket est clos en faux positif avec un lien « doublon »."""
        staff(user)
        # Cloisonnement d'abord, sans verrou ; puis les deux lignes verrouillées dans un ordre stable et relues.
        src = load_ticket(db, user, ref, verrou=False)
        dst = load_ticket(db, user, body.into, verrou=False)
        if verrouiller_tickets(db, [src, dst]):
            raise HTTPException(404, "Ticket introuvable.")
        require_open(src)
        require_open(dst)
        if src.id == dst.id or src.tenant_id != dst.tenant_id:
            raise HTTPException(422, "Fusion impossible : deux tickets distincts du même client sont nécessaires.")
        moved = db.execute(update(RawAlert).where(RawAlert.ticket_id == src.id).values(ticket_id=dst.id)).rowcount
        db.execute(update(Comment).where(Comment.ticket_id == src.id).values(ticket_id=dst.id))
        observables.deplacer(db, src.id, dst.id)
        dst.occurrences += src.occurrences
        dst.updated_at = utcnow()
        src.verdict, src.status, src.updated_at = "faux_positif", "faux_positif", utcnow()
        src.closed_at = src.qualified_at = src.updated_at
        src.crisis = False
        db.add(TicketLink(tenant_id=src.tenant_id, ticket_id=src.id, other_id=dst.id, kind="doublon",
                          created_by=user.username))
        event(db, src, user, "fusion", {"vers": dst.ref}, visible_client=True)
        event(db, src, user, "fusion_motif", {"motif": body.reason, "alertes_deplacees": moved})
        event(db, dst, user, "fusion_recue", {"depuis": src.ref, "alertes": moved})
        commit(db)
        return {"ref": src.ref, "merged_into": dst.ref, "occurrences": dst.occurrences}

    # ---------------------------------------------------------------- historique des versions du corps du ticket
    @app.get("/api/v1/tickets/{ref}/body-history")
    def body_history(ref: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Qui a modifié la description, quand, et ce qu'elle contenait avant (plan : historique des versions)."""
        staff(user)
        t = load_ticket(db, user, ref)
        rows = db.scalars(select(TicketEvent).where(TicketEvent.ticket_id == t.id, TicketEvent.action == "description")
                          .order_by(TicketEvent.ts)).all()
        out = {"current": t.body_html, "versions": [
            {"ts": rfc3339(e.ts), "actor": e.actor, "html": (e.details or {}).get("version_precedente", ""),
             "truncated": bool((e.details or {}).get("tronquee")), "length": (e.details or {}).get("version_precedente_longueur"),
             "sha256": (e.details or {}).get("version_precedente_sha256")} for e in rows]}
        # Les versions antérieures sont du contenu que la lecture du ticket ne montre pas : leur consultation est tracée.
        audit.record(db, user.username, "ticket.body_history", "ticket", t.ref, t.tenant_id, {"versions": len(rows)})
        commit(db)
        return out

    # ---------------------------------------------------------------- affectation en masse
    @app.post("/api/v1/tickets/bulk-assign")
    def bulk_assign(body: BulkAssignIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        staff(user)
        target = None
        if body.username:
            target = db.scalars(select(User).where(User.username == body.username)).first()
            if target is None or not target.active or target.role not in ("analyst", "manager"):
                raise HTTPException(422, "Utilisateur inconnu ou inactif.")

        def affecter(t: Ticket) -> None:
            require_open(t)
            if target is not None and t.tenant_id not in [x.id for x in target.tenants]:
                raise HTTPException(422, "Utilisateur non affecté à ce client.")
            ctx.assign_ticket(db, user, t, target)
        results = en_lot(db, user, body.refs, affecter)
        commit(db)
        return {"results": results, "done": sum(1 for x in results if x["ok"])}

    # ---------------------------------------------------------------- clôture en lot
    @app.post("/api/v1/tickets/bulk-false-positive")
    def bulk_false_positive(body: ClotureLotIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Qualifie en faux positif et clôt jusqu'à 200 tickets, avec un seul motif (ADR-0048, lot 7). Un ticket protégé
        (criticité ou gravité Élevée ou Critique, équipement sensible ou vital), en crise, en réponse ou déjà qualifié
        autrement est refusé : il se traite sur sa fiche."""
        staff(user)
        reason = body.reason.strip()
        if len(reason) < MIN_REASON:
            raise HTTPException(422, f"Un motif d'au moins {MIN_REASON} caractères est obligatoire pour clore en false positive.")
        n, regles_vues = len(dict.fromkeys(body.refs)), {}

        def clore(t: Ticket) -> None:
            require_open(t)
            if rafales.protege(t) or t.gravite in reglages.CRITICITES_PROTEGEES:
                raise HTTPException(409, "Ticket protégé (High, Critical, équipement sensible ou vital) : à clore sur sa fiche.")
            if t.crisis or t.status not in ("nouveau", "en_evaluation"):
                raise HTTPException(409, "Ticket en réponse ou en crise : à clore sur sa fiche.")
            if t.verdict not in (None, "faux_positif"):
                raise HTTPException(409, "Ticket déjà qualifié autrement : à requalifier sur sa fiche.")
            if t.approfondir_at:
                raise HTTPException(409, "Ticket à approfondir : le verdict se donne sur sa fiche.")
            old, now = t.status, utcnow()
            t.verdict, t.status, t.rex_required = "faux_positif", "faux_positif", False
            t.qualified_at = t.closed_at = t.updated_at = now
            if t.demande_client == "cloture":
                t.demande_client = None
            inbox.prevenir_clients(db, t, "incident_resolu", actor=None)
            # Une entrée au journal d'audit par ticket, avec la qualification et son motif. Le client voit le changement
            # de statut, jamais le motif.
            db.add(TicketEvent(ticket_id=t.id, actor=user.username, action="statut", visible_client=True,
                               details={"from": old, "to": "faux_positif"}))
            event(db, t, user, "motif_faux_positif", {"motif": reason, "verdict": "faux_positif", "statut_avant": old, "en_lot": n})
            if t.rule_id:
                regles_vues.setdefault(t.tenant_id, set()).add(t.rule_id)
        results = en_lot(db, user, body.refs, clore)
        commit(db)
        ouverts = []
        for tenant_id, ids in sorted(regles_vues.items()):
            # Seuil de faux positifs, comme après une qualification : seconde transaction, un échec n'annule rien.
            try:
                ouverts += [r.ref for r in reglages.examiner_seuil(db, tenant_id, sorted(ids))]
                commit(db)
            except Exception:
                db.rollback()
                log.exception("Threshold de false positives après une clôture en lot")
        return {"results": results, "done": sum(1 for x in results if x["ok"]), "reglages_ouverts": ouverts}

    # ---------------------------------------------------------------- modèles
    @app.get("/api/v1/templates")
    def templates_list(kind: str | None = None, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        staff(user)
        ids = [t.id for t in user.tenants]
        q = select(Template).where((Template.tenant_id.is_(None)) | (Template.tenant_id.in_(ids))).order_by(Template.name)
        if kind:
            q = q.where(Template.kind == kind)
        tenants = {t.id: t.key for t in user.tenants}
        return {"items": [{"id": m.id, "kind": m.kind, "name": m.name, "body_html": m.body_html,
                           "client": tenants.get(m.tenant_id)} for m in db.scalars(q)]}

    @app.post("/api/v1/templates", status_code=201)
    def templates_create(body: TemplateIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        staff(user)
        if body.kind not in ("commentaire", "synthese"):
            raise HTTPException(422, "Type attendu : commentaire ou synthese.")
        tenant_id = None
        if body.client:
            tenant = next((t for t in user.tenants if t.key == body.client.upper()), None)
            if tenant is None:
                raise HTTPException(422, "Client inconnu ou non affecté.")
            tenant_id = tenant.id
        else:
            if user.role != "manager":
                raise HTTPException(403, "Seul un manager crée un modèle commun à tous les clients.")
            ctx.require_objets_communs(db, user, "Modèle commun à tous les clients")
        m = Template(tenant_id=tenant_id, kind=body.kind, name=body.name, body_html=clean_html(body.body_html),
                     created_by=user.username)
        db.add(m)
        db.flush()
        audit.record(db, user.username, "template.create", "template", m.id, tenant_id, {"name": body.name})
        commit(db)
        return {"id": m.id}

    @app.delete("/api/v1/templates/{template_id}")
    def templates_delete(template_id: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        staff(user)
        m = db.get(Template, template_id[:36])
        visible = m and (m.tenant_id is None or m.tenant_id in [t.id for t in user.tenants])
        if not visible:
            raise HTTPException(404, "Modèle introuvable.")
        if m.tenant_id is None:
            # Modèle commun : ni son auteur ni un manager limité à certains clients ne le retire (ADR-0041).
            if user.role != "manager":
                raise HTTPException(403, "Seul un manager supprime un modèle commun à tous les clients.")
            ctx.require_objets_communs(db, user, "Modèle commun à tous les clients")
        elif user.role != "manager" and m.created_by != user.username:
            raise HTTPException(403, "Seul son auteur ou un manager supprime ce modèle.")
        db.delete(m)
        audit.record(db, user.username, "template.delete", "template", m.id, m.tenant_id)
        commit(db)
        return {"status": "ok"}

    # ---------------------------------------------------------------- notifications dans l'interface
    def affichees(user: User):
        """Notifications du compte qu'il n'a pas supprimées. Les échéances dépassées n'en sont plus (ADR-0054) : la page
        les compte sur un bandeau ; celles déposées par une version antérieure ne sont plus montrées."""
        return (InboxItem.user_id == user.id, InboxItem.supprimee_at.is_(None), InboxItem.kind != "echeance")

    def non_lues(db: DbSession, user: User) -> int:
        return db.scalar(select(func.count()).select_from(InboxItem)
                         .where(*affichees(user), InboxItem.read_at.is_(None))) or 0

    def en_retard(db: DbSession, user: User) -> int:
        """Tickets ouverts affectés au compte, chez ses clients seulement, dont l'échéance est dépassée [PDIS IV.3.8.g]."""
        if user.role not in ROLES_EQUIPE or (user.notif_prefs or {}).get("echeance") is False:
            return 0
        tenants = {t.id: t for t in user.tenants}
        rows = db.scalars(select(Ticket).where(Ticket.assignee_id == user.id, Ticket.tenant_id.in_(list(tenants)),
                                               Ticket.status.not_in(TERMINAL_STATUSES)))
        return sum(1 for t in rows if sla.state(t, tenants[t.tenant_id])["overdue"])

    @app.get("/api/v1/notifications")
    def inbox_list(limit: int = 30, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Notifications du compte, de la plus récente à la plus ancienne. Le titre et l'état viennent du ticket au moment
        de la lecture, si le compte peut encore l'ouvrir : ils ne sont pas enregistrés avec la notification."""
        rows = db.scalars(select(InboxItem).where(*affichees(user))
                          .order_by(InboxItem.ts.desc(), InboxItem.id).limit(max(1, min(limit, 200)))).all()
        lisibles = {t.ref: t for t in db.scalars(select(Ticket).where(
            Ticket.ref.in_({n.ticket_ref for n in rows}), Ticket.tenant_id.in_([t.id for t in user.tenants])))}

        def vue(n: InboxItem) -> dict:
            t = lisibles.get(n.ticket_ref)
            titre = (t.titre_client or t.title if user.role == "client" else t.title) if t else None
            return {"id": n.id, "kind": n.kind, "ref": n.ticket_ref, "actor": n.actor, "ts": rfc3339(n.ts),
                    "read": n.read_at is not None, "titre": titre,
                    "a_faire": bool(t and n.kind in INBOX_KINDS_A_FAIRE and t.status not in TERMINAL_STATUSES)}

        total = db.scalar(select(func.count()).select_from(InboxItem).where(*affichees(user))) or 0
        return {"unread": non_lues(db, user), "total": total, "en_retard": en_retard(db, user), "items": [vue(n) for n in rows]}

    @app.get("/api/v1/notifications/count")
    def inbox_count(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        return {"unread": non_lues(db, user)}

    def les_miennes(user: User, ids: list[str]):
        return InboxItem.user_id == user.id, InboxItem.id.in_([i[:36] for i in ids])

    @app.post("/api/v1/notifications/read")
    def inbox_read(body: ReadIn | None = None, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Marque lues les notifications désignées, toutes sans corps ; `lu` à faux les remet non lues."""
        lu = body is None or body.lu
        if not lu and not (body and body.ids):
            raise HTTPException(422, "Indiquer les notifications à remettre non lues.")
        q = update(InboxItem).where(*(les_miennes(user, body.ids) if body and body.ids is not None else affichees(user)))
        if lu:
            q = q.where(InboxItem.read_at.is_(None))
        db.execute(q.values(read_at=utcnow() if lu else None))
        db.commit()
        return {"status": "ok"}

    @app.post("/api/v1/notifications/delete")
    def inbox_delete(body: SuppressionIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Supprime les notifications désignées, ou toutes les lues. Renvoie leurs identifiants, pour annuler."""
        if (body.ids is None) != body.lues:
            raise HTTPException(422, "Indiquer soit des notifications, soit toutes les lues.")
        q = select(InboxItem.id).where(*affichees(user))
        q = q.where(InboxItem.read_at.is_not(None)) if body.lues else q.where(InboxItem.id.in_([i[:36] for i in body.ids]))
        ids = list(db.scalars(q))
        for i in range(0, len(ids), 500):
            db.execute(update(InboxItem).where(*les_miennes(user, ids[i:i + 500])).values(supprimee_at=utcnow()))
        db.commit()
        return {"ids": ids}

    @app.post("/api/v1/notifications/restore")
    def inbox_restore(body: AnnulationIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Annule une suppression."""
        for i in range(0, len(body.ids), 500):
            db.execute(update(InboxItem).where(*les_miennes(user, body.ids[i:i + 500])).values(supprimee_at=None))
        db.commit()
        return {"status": "ok"}

    def kinds_of(user: User) -> tuple[str, ...]:
        return INBOX_KINDS_CLIENT if user.role == "client" else INBOX_KINDS_EQUIPE

    @app.get("/api/v1/me/preferences")
    def prefs_get(user: User = Depends(current_user)):
        kinds = kinds_of(user)
        return {"kinds": list(kinds), "prefs": {k: (user.notif_prefs or {}).get(k, True) for k in kinds}}

    @app.put("/api/v1/me/preferences")
    def prefs_put(body: PrefsIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        kinds = kinds_of(user)
        if any(k not in kinds for k in body.prefs):
            raise HTTPException(422, f"Types attendus parmi : {', '.join(kinds)}.")
        user.notif_prefs = {k: bool(v) for k, v in body.prefs.items()}
        db.commit()
        return {"prefs": user.notif_prefs}

    # ---------------------------------------------------------------- filtres enregistrés
    @app.get("/api/v1/me/filters")
    def filters_list(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        rows = db.scalars(select(SavedFilter).where(SavedFilter.user_id == user.id).order_by(SavedFilter.name)).all()
        return {"items": [{"id": f.id, "name": f.name, "params": f.params} for f in rows]}

    @app.post("/api/v1/me/filters", status_code=201)
    def filters_create(body: FilterIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        params = {k: v for k, v in body.params.items() if k in FILTER_KEYS and isinstance(v, (str, bool, int))}
        count = db.scalar(select(func.count()).select_from(SavedFilter).where(SavedFilter.user_id == user.id)) or 0
        if count >= 30:
            raise HTTPException(409, "30 filtres enregistrés au maximum.")
        f = SavedFilter(user_id=user.id, name=body.name, params=params)
        db.add(f)
        db.commit()
        return {"id": f.id, "name": f.name, "params": f.params}

    @app.delete("/api/v1/me/filters/{filter_id}")
    def filters_delete(filter_id: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        res = db.execute(delete(SavedFilter).where(SavedFilter.id == filter_id[:36], SavedFilter.user_id == user.id))
        db.commit()
        if not res.rowcount:
            raise HTTPException(404, "Filtre introuvable.")
        return {"status": "ok"}
