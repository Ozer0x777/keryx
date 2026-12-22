"""Notifications dans l'interface (cloche). Référence et nature de l'événement seulement, pas de détail.

Qui prévenir pour un ticket se décide ici, et nulle part ailleurs : un compte de l'équipe n'est prévenu que s'il peut
encore ouvrir le ticket (actif, analyste ou manager, affecté au client du ticket) [PDIS IV.3.8.g ; PRIS IV.3.d ;
ISO/IEC 27002:2022 5.18]. Keryx n'envoie aucun courriel nominatif à l'équipe : la cloche est le seul canal concerné."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from . import audit
from .db import verrouiller_ligne
from .ids import utcnow
from .models import TERMINAL_STATUSES, InboxItem, Ticket, TicketEvent, User, UserTenant

ROLES_EQUIPE = ("analyst", "manager")


def push(db: DbSession, user: User, kind: str, ticket_ref: str, actor: str | None = None,
         dedup_key: str | None = None) -> bool:
    """Dépose une notification si l'utilisateur ne l'a pas désactivée et si elle n'existe pas déjà."""
    if user is None or not user.active:
        return False
    if (user.notif_prefs or {}).get(kind) is False:
        return False
    if dedup_key and db.scalars(select(InboxItem.id).where(InboxItem.user_id == user.id,
                                                           InboxItem.dedup_key == dedup_key)).first():
        return False
    try:
        with db.begin_nested():
            db.add(InboxItem(user_id=user.id, kind=kind, ticket_ref=ticket_ref, actor=actor, dedup_key=dedup_key))
            db.flush()
    except IntegrityError:
        return False  # déposée entre-temps par une requête concurrente
    return True


def peut_etre_prevenu(user: User | None, t: Ticket) -> bool:
    """Le compte peut-il encore lire ce ticket ? Actif, toujours agent du SOC, toujours affecté au client du ticket.
    Un compte retiré du client n'apprend plus rien du ticket, pas même sa référence [PRIS IV.3.d]."""
    return bool(user is not None and user.active and user.role in ROLES_EQUIPE
                and t.tenant_id in [x.id for x in user.tenants])


def qui_prevenir(db: DbSession, t: Ticket) -> list[User]:
    """Qui prévenir pour ce ticket : l'assigné s'il peut encore le lire ; sinon (ticket non assigné, compte désactivé,
    rôle ou affectation changés) toute l'équipe du client, pour que le message atteigne quelqu'un."""
    assignee = db.get(User, t.assignee_id) if t.assignee_id else None
    if peut_etre_prevenu(assignee, t):
        return [assignee]
    equipe = (select(User).join(UserTenant, UserTenant.user_id == User.id)
              .where(UserTenant.tenant_id == t.tenant_id, User.role.in_(ROLES_EQUIPE), User.active.is_(True))
              .order_by(User.id))
    return list(db.scalars(equipe).all())


def prevenir_equipe(db: DbSession, t: Ticket, kind: str, actor: str | None = None) -> None:
    """Prévient l'assigné, sinon l'équipe du client du ticket (cloche), selon leurs préférences."""
    for u in qui_prevenir(db, t):
        push(db, u, kind, t.ref, actor=actor)


def prevenir(db: DbSession, user: User | None, t: Ticket, kind: str, actor: str | None = None,
             dedup_key: str | None = None) -> bool:
    """Prévient un compte désigné de l'équipe (assigné, personne mentionnée), seulement s'il peut lire le ticket."""
    return peut_etre_prevenu(user, t) and push(db, user, kind, t.ref, actor=actor, dedup_key=dedup_key)


def retirer_du_perimetre(db: DbSession, compte: User, acteur: str, tenant_ids: set[str] | None) -> dict:
    """Un compte perd l'accès à des clients (tenant_ids), ou change de nature (None : tous ses tickets et toute sa
    cloche) : ses tickets ouverts de ces clients sont désaffectés, avec un événement au registre du ticket et une entrée
    au journal, et sa cloche est vidée de ce qui porte sur leurs tickets. Sans cela le ticket resterait affecté à
    quelqu'un qui ne peut plus l'ouvrir, et la cloche garderait la référence et l'activité de tickets devenus
    illisibles [PDIS IV.3.8.g ; PRIS IV.3.d ; ISO/IEC 27002:2022 5.18]. À appeler avant toute écriture au journal
    dans la transaction : les lignes des tickets sont verrouillées d'abord, par identifiant croissant (keryx/db.py).
    Renvoie les références désaffectées et le nombre d'éléments retirés de la cloche."""
    if tenant_ids is not None and not tenant_ids:
        return {"tickets": [], "cloche": 0}
    perimetre = [] if tenant_ids is None else [Ticket.tenant_id.in_(tenant_ids)]
    idents = db.scalars(select(Ticket.id).where(Ticket.assignee_id == compte.id,
                                                Ticket.status.not_in(TERMINAL_STATUSES), *perimetre)).all()
    tickets = [t for t in (verrouiller_ligne(db, Ticket, i) for i in sorted(idents))
               if t is not None and t.assignee_id == compte.id and t.status not in TERMINAL_STATUSES]
    for t in tickets:
        details = {"assignee": None, "avant": compte.username, "motif": "retrait_du_client"}
        t.assignee_id, t.updated_at = None, utcnow()
        db.add(TicketEvent(ticket_id=t.id, actor=acteur, action="affectation", details=details))
        audit.record(db, acteur, "ticket.affectation", "ticket", t.ref, t.tenant_id, details)
    # Suppression objet par objet : la synchronisation des portails suit les objets de la session (keryx/synchro.py).
    elements = select(InboxItem).where(InboxItem.user_id == compte.id)
    if tenant_ids is not None:
        elements = elements.where(InboxItem.ticket_ref.in_(select(Ticket.ref).where(Ticket.tenant_id.in_(tenant_ids))))
    retires = db.scalars(elements).all()
    for i in retires:
        db.delete(i)
    return {"tickets": [t.ref for t in tickets], "cloche": len(retires)}


def prevenir_clients(db: DbSession, t: Ticket, kind: str, actor: str | None = None) -> None:
    """Prévient les comptes Client actifs du client du ticket (cloche), selon leurs préférences."""
    # Filtre en base, par la table d'association : seuls les comptes rattachés au client du ticket sont chargés.
    comptes = (select(User).join(UserTenant, UserTenant.user_id == User.id)
               .where(UserTenant.tenant_id == t.tenant_id, User.role == "client", User.active.is_(True))
               .order_by(User.id))
    for u in db.scalars(comptes).all():
        push(db, u, kind, t.ref, actor=actor)
