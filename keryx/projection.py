"""Projection client : ce que le rôle Client voit de son client, ligne par ligne et colonne par colonne (ADR-0027).

Une seule définition sert à deux usages, pour que ce que voit le client et ce que reçoit son portail ne puissent pas
diverger [PDIS IV.3.8.g, IV.3.13.b, e] :

- l'API du mode tout-en-un filtre avec `visible(...)` ce qu'elle montre au rôle Client ;
- la console copie vers le portail du client les lignes de `objets(...)`, réduites aux colonnes de `COLONNES`, et le
  portail les inscrit dans sa base avec `appliquer(...)`.

Rien d'autre n'entre dans la projection. Jamais : alertes brutes, commentaires et événements internes, pièces non
visibles, synthèse et bloc PRIS de l'équipe, classification ISI, échéances, astreinte, recherches VirusTotal, journal
d'audit de l'équipe, réglages Wazuh et secrets, comptes et secrets des autres utilisateurs, autres clients.

Les valeurs que l'API calcule à partir de données internes sont calculées ici, côté console : le collecteur d'un
ticket ancien (lu dans l'alerte brute) ; l'état du relevé du parc, transmis par des valeurs témoins (« (console) »)
qui ne contiennent ni adresse ni compte.

Le test `tests/test_projection.py` le prouve : une base qui ne contient que la projection d'un client donne au rôle
Client exactement les mêmes réponses de l'API que la base complète.
"""
from __future__ import annotations

import base64
import json
from collections.abc import Iterable, Iterator
from datetime import datetime

from sqlalchemy import DateTime, LargeBinary, select, true
from sqlalchemy.orm import Session as DbSession

from . import attachments as att
from .ids import as_utc, rfc3339
from .models import (
    ActionClient,
    Attachment,
    Comment,
    InboxItem,
    MesureEndiguement,
    Notification,
    Observable,
    RawAlert,
    Tenant,
    Ticket,
    TicketEvent,
    Timestamp,
    User,
    WazuhAgent,
    WazuhAgentEvent,
)

# Valeur témoin : « réglé dans la console ». Le portail sait qu'un réglage existe, jamais lequel.
TEMOIN = "(console)"
# Mot de passe inutilisable : un compte projeté (auteur d'un commentaire, assigné) ne peut pas se connecter.
INUTILISABLE = "!"

# Colonnes copiées, par type d'objet. Toute colonne absente reste vide (ou à sa valeur par défaut) dans le portail.
COLONNES: dict[str, tuple[type, tuple[str, ...]]] = {
    "client": (Tenant, (
        "id", "key", "name", "tlp_plancher", "max_attachment_mb", "pieces_max_mo", "acquittement_rapport", "wazuh_manager_version",
        "wazuh_agents_polled_at", "wazuh_agents_error", "wazuh_events_ok", "wazuh_api_url", "wazuh_api_user",
        "wazuh_api_password", "wazuh_indexer_url", "wazuh_indexer_user", "wazuh_indexer_password",
        "importance_equipements", "created_at")),
    # Personnes nommées dans ce que le client voit (auteur, assigné, déposant) : nom et identifiant, jamais un secret.
    "personne": (User, ("id", "username", "display_name", "role")),
    # Comptes du client : leur cycle de vie (création, désactivation, activation à refaire) vient de la console ; leurs
    # secrets ne vivent que sur le portail (ADR-0027, décision 2). Le code d'activation n'y figure que haché.
    "compte": (User, ("id", "username", "display_name", "role", "email", "active", "enroll_code_hash",
                      "enroll_code_expires", "activation_gen")),
    "ticket": (Ticket, (
        "id", "tenant_id", "seq", "ref", "title", "body_html", "status", "tlp", "criticite_initiale", "gravite",
        "verdict", "dommages", "importance", "impact", "risque", "rule_id", "rule_level", "rule_niveau", "format_alerte", "rule_description",
        "rule_groups", "rule_version", "agent_id", "agent_name", "agent_ip", "mitre", "mitre_source", "classification",
        "niveau_classification", "collecteur", "etat_client", "titre_client", "resume_client", "resume_client_le",
        "demande_client", "etat_client_at", "occurrences", "rex_required", "assignee_id", "detected_at", "last_seen_at",
        "created_at", "updated_at", "qualified_at", "acquitted_at", "closed_at", "crisis")),
    "commentaire": (Comment, ("id", "ticket_id", "author_id", "body_html", "visible_client", "created_at")),
    "evenement": (TicketEvent, ("id", "ticket_id", "ts", "actor", "action", "details", "visible_client")),
    "piece": (Attachment, (
        "id", "ticket_id", "tenant_id", "kind", "filename", "content_type", "size", "sha256", "description",
        "collected_at", "method", "sensitivity", "location", "scan_status", "scan_detail", "lifecycle",
        "visible_client", "uploaded_by", "created_at")),
    "horodatage": (Timestamp, (
        "id", "object_type", "object_id", "tenant_id", "message", "token", "gen_time", "serial", "tsa_url",
        "created_by", "created_at")),
    "mesure": (MesureEndiguement, (
        "id", "ticket_id", "tenant_id", "type", "libelle", "etat", "decision_par", "commentaire", "cree_par", "cree_le",
        "maj_par", "maj_le")),
    "action": (ActionClient, (
        "id", "ticket_id", "tenant_id", "libelle", "etat", "commentaire", "cree_par", "cree_le", "maj_par", "maj_le")),
    "releve": (Observable, ("id", "tenant_id", "ticket_id", "kind", "value", "created_at")),
    "agent": (WazuhAgent, (
        "id", "tenant_id", "agent_id", "name", "ip", "os_name", "os_version", "version", "status", "groups",
        "last_keepalive", "registered_at", "last_event_at", "status_since", "missed", "updated_at")),
    "agent_etat": (WazuhAgentEvent, ("id", "tenant_id", "agent_id", "status", "previous", "source", "at")),
    "cloche": (InboxItem, ("id", "user_id", "ts", "kind", "ticket_ref", "actor", "dedup_key")),
    # Registre des notifications adressées au client (PDIS IV.3.13.b : stockage des notifications sur son portail).
    # Ni l'astreinte ni l'escalade de l'équipe (motif renseigné) : elles ne le concernent pas.
    "notification": (Notification, ("id", "tenant_id", "ticket_id", "ts", "channel", "recipient", "content", "status",
                                    "attempts")),
}
TYPES = tuple(COLONNES)
# Ordre d'application : un objet arrive après ceux qu'il référence (clés étrangères).
ORDRE = ("client", "personne", "compte", "ticket", "commentaire", "evenement", "piece", "horodatage", "mesure", "action",
         "releve", "agent", "agent_etat", "cloche", "notification")
assert set(ORDRE) == set(TYPES)
# Objets rattachés à un ticket (retirés du portail quand ils sortent de la projection du ticket).
TYPES_DE_TICKET = ("ticket", "commentaire", "evenement", "piece", "horodatage", "mesure", "action", "releve")


def visible(model):
    """Condition SQL : la ligne de `model` est montrée au client (en plus du filtre par client du ticket)."""
    if model in (Comment, TicketEvent, Attachment):
        return model.visible_client.is_(True)
    if model is Notification:
        return Notification.motif.is_(None)
    return true()


def _valeur(col, v):
    if v is None:
        return None
    if isinstance(col.type, DateTime):
        return rfc3339(v)
    if isinstance(col.type, LargeBinary):
        return base64.b64encode(v).decode("ascii")
    return v


def _lire(col, v):
    if v is None:
        return None
    if isinstance(col.type, DateTime):
        return as_utc(datetime.fromisoformat(v.replace("Z", "+00:00")))
    if isinstance(col.type, LargeBinary):
        return base64.b64decode(v)
    return v


def ligne(kind: str, obj) -> dict:
    """Colonnes copiées d'un objet, en valeurs JSON (dates RFC 3339, octets en base64)."""
    model, cols = COLONNES[kind]
    table = model.__table__.c
    return {c: _valeur(table[c], getattr(obj, c)) for c in cols}


def empreinte(data: dict) -> str:
    """Empreinte d'une ligne projetée : la console ne renvoie un objet que s'il a changé."""
    import hashlib
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                                     default=str).encode()).hexdigest()


def collecteur(db: DbSession, t: Ticket) -> str | None:
    """Manager Wazuh qui a transmis l'alerte (PDIS IV.2.1.w) ; pour un ticket ancien, lu dans l'alerte brute."""
    if t.collecteur:
        return t.collecteur
    raw = db.scalars(select(RawAlert.payload).where(RawAlert.ticket_id == t.id).limit(1)).first()
    try:
        raw = json.loads(raw) if raw else None
    except ValueError:
        raw = None
    m = raw.get("manager") if isinstance(raw, dict) else None
    if not isinstance(m, dict):
        return None
    from .ingest import _str      # même nettoyage qu'à l'ingestion : l'alerte brute n'est pas une donnée sûre
    return _str(m.get("name"), 200) or None


def _client(t: Tenant) -> dict:
    d = ligne("client", t)
    # Réglages Wazuh : seulement leur existence. Le motif du dernier échec du relevé reste à l'équipe (le client sait
    # qu'il a échoué, comme dans l'API).
    for f in ("wazuh_api_url", "wazuh_api_user", "wazuh_api_password", "wazuh_indexer_url", "wazuh_indexer_user",
              "wazuh_indexer_password"):
        d[f] = TEMOIN if d[f] else None
    d["wazuh_agents_error"] = TEMOIN if d["wazuh_agents_error"] else None
    return d


def _ticket(db: DbSession, t: Ticket, tenant: Tenant) -> dict:
    d = ligne("ticket", t)
    d["collecteur"] = collecteur(db, t)
    if not tenant.acquittement_rapport:
        d["acquitted_at"] = None      # dans le rapport du client seulement si le manager l'a choisi (ADR-0032)
    return d


def objets(db: DbSession, tenant: Tenant, tickets: Iterable[str] | None = None) -> Iterator[tuple[str, str, dict]]:
    """Projection du client `tenant` : (type, identifiant, colonnes), dans l'ordre d'application. `tickets` : limiter
    aux objets de ces tickets (synchronisation au fil de l'eau) ; None : tout le client."""
    ids = None if tickets is None else list(tickets)
    tid = tenant.id
    yield "client", tid, _client(tenant)

    def de_tickets(model):
        q = select(model).join(Ticket, Ticket.id == model.ticket_id).where(Ticket.tenant_id == tid, visible(model))
        return q if ids is None else q.where(model.ticket_id.in_(ids))

    tq = select(Ticket).where(Ticket.tenant_id == tid)
    if ids is not None:
        tq = tq.where(Ticket.id.in_(ids))
    tickets_ = db.scalars(tq.order_by(Ticket.seq)).all()
    comments = db.scalars(de_tickets(Comment).order_by(Comment.created_at)).all()
    events = db.scalars(de_tickets(TicketEvent).order_by(TicketEvent.ts)).all()
    pieces = db.scalars(de_tickets(Attachment).order_by(Attachment.created_at)).all()

    # Personnes nommées : assignés, auteurs, déposants ; et les comptes du client (sans aucun secret).
    noms = {t.assignee_id for t in tickets_ if t.assignee_id} | {c.author_id for c in comments} | {
        a.uploaded_by for a in pieces}
    comptes = comptes_du_client(db, tid)
    ids_comptes = {u.id for u in comptes}
    noms -= ids_comptes
    if noms:
        for u in db.scalars(select(User).where(User.id.in_(noms)).order_by(User.id)):
            yield "personne", u.id, ligne("personne", u)
    for u in sorted(comptes, key=lambda u: u.id):
        yield "compte", u.id, ligne("compte", u)

    for t in tickets_:
        yield "ticket", t.id, _ticket(db, t, tenant)
    for c in comments:
        yield "commentaire", c.id, ligne("commentaire", c)
    for e in events:
        yield "evenement", e.id, ligne("evenement", e)
    for a in pieces:
        yield "piece", a.id, ligne("piece", a)
    if pieces:
        for h in db.scalars(select(Timestamp).where(Timestamp.object_type == "attachment",
                                                    Timestamp.object_id.in_([a.id for a in pieces]))):
            yield "horodatage", h.id, ligne("horodatage", h)
    for model, kind in ((MesureEndiguement, "mesure"), (ActionClient, "action"), (Observable, "releve")):
        q = select(model).where(model.tenant_id == tid)
        if ids is not None:
            q = q.where(model.ticket_id.in_(ids))
        for o in db.scalars(q.order_by(model.id)):
            yield kind, o.id, ligne(kind, o)
    if ids is not None:
        return          # le parc, la cloche et les notifications ne dépendent pas d'un ticket : relevés à part
    yield from parc(db, tenant)
    yield from cloche_et_notifications(db, tenant, comptes)


def parc(db: DbSession, tenant: Tenant) -> Iterator[tuple[str, str, dict]]:
    """Parc d'agents du client et historique de leurs états, pour le manager Wazuh courant seulement."""
    for a in db.scalars(select(WazuhAgent).where(WazuhAgent.tenant_id == tenant.id).order_by(WazuhAgent.id)):
        yield "agent", a.id, ligne("agent", a)
    source = tenant.wazuh_api_url or ""
    for e in db.scalars(select(WazuhAgentEvent).where(WazuhAgentEvent.tenant_id == tenant.id,
                                                      WazuhAgentEvent.source == source).order_by(WazuhAgentEvent.id)):
        d = ligne("agent_etat", e)
        d["source"] = TEMOIN if source else ""
        yield "agent_etat", e.id, d


def cloche_et_notifications(db: DbSession, tenant: Tenant, comptes: list[User] | None = None
                            ) -> Iterator[tuple[str, str, dict]]:
    if comptes is None:
        comptes = [u for u in db.scalars(select(User).where(User.role == "client"))
                   if tenant.id in [x.id for x in u.tenants]]
    if comptes:
        for i in db.scalars(select(InboxItem).where(InboxItem.user_id.in_([u.id for u in comptes]))
                            .order_by(InboxItem.id)):
            yield "cloche", i.id, ligne("cloche", i)
    for n in db.scalars(select(Notification).where(Notification.tenant_id == tenant.id, visible(Notification))
                        .order_by(Notification.id)):
        yield "notification", n.id, ligne("notification", n)


def comptes_du_client(db: DbSession, tenant_id: str) -> list[User]:
    return [u for u in db.scalars(select(User).where(User.role == "client")) if tenant_id in [x.id for x in u.tenants]]


def appliquer(db: DbSession, kind: str, oid: str, data: dict) -> None:
    """Inscrit une ligne projetée dans la base d'un portail : création ou mise à jour des seules colonnes projetées.
    N'efface jamais ce qui vit seulement sur le portail (secrets des comptes, lecture d'une notification)."""
    model, cols = COLONNES[kind]
    if set(data) - set(cols):
        raise ValueError(f"Colonnes inattendues pour {kind} : {sorted(set(data) - set(cols))}")
    if data.get("id") != oid:
        raise ValueError("Identifiant incohérent.")
    table = model.__table__.c
    valeurs = {c: _lire(table[c], data.get(c)) for c in cols}
    obj = db.get(model, oid)
    if obj is None:
        obj = model(**valeurs)
        if kind in ("personne", "compte"):
            # Aucun moyen de connexion à la création : une personne nommée n'en aura jamais ; un compte du client crée
            # les siens sur le portail, à l'activation.
            obj.password_hash, obj.totp_secret, obj.recovery_codes, obj.enrolled = INUTILISABLE, "", [], False
            if kind == "personne":
                obj.active = False
        db.add(obj)
    else:
        for c, v in valeurs.items():
            setattr(obj, c, v)
    db.flush()


def supprimer(db: DbSession, kind: str, oid: str) -> bool:
    """Retire du portail un objet qui n'est plus dans la projection (commentaire rendu interne, pièce masquée…)."""
    model, _ = COLONNES[kind]
    obj = db.get(model, oid)
    if obj is None:
        return False
    db.delete(obj)
    db.flush()
    return True


def contenu_projete(a: Attachment) -> bool:
    """Le contenu d'une pièce visible suit sa ligne vers le portail s'il est téléchargeable par le client : ni preuve
    externe, ni fichier isolé (quarantaine, non analysable : jamais servi au client), ni pièce restituée ou détruite."""
    return bool(a.visible_client and a.storage_name and a.kind != "preuve_externe" and not att.isole(a.scan_status)
                and a.lifecycle == "conserve")


def lire_contenu(settings, a: Attachment) -> bytes:
    return att.read(settings, a.storage_name, False)


def poser_contenu(db: DbSession, settings, oid: str, data: bytes) -> None:
    """Portail : enregistre le contenu d'une pièce projetée après contrôle de son empreinte (SHA-256 du registre)."""
    import hashlib
    a = db.get(Attachment, oid)
    if a is None:
        raise ValueError("Pièce inconnue.")
    if hashlib.sha256(data).hexdigest() != a.sha256:
        raise ValueError("Hash du contenu différent de celle du registre.")
    if a.storage_name:
        att.destroy(settings, a.storage_name, False)
    a.storage_name = att.store(settings, data, False)
    db.flush()


def rattacher_comptes(db: DbSession, tenant_id: str, ids: Iterable[str]) -> None:
    """Sur le portail, les comptes du client sont rattachés à son seul client (cloisonnement par client inchangé)."""
    tenant = db.get(Tenant, tenant_id)
    for u in db.scalars(select(User).where(User.id.in_(list(ids)), User.role == "client")):
        if tenant not in u.tenants:
            u.tenants = [tenant]
    db.flush()


__all__ = ["COLONNES", "ORDRE", "TEMOIN", "TYPES", "TYPES_DE_TICKET", "appliquer", "collecteur", "comptes_du_client", "empreinte",
           "ligne", "contenu_projete", "lire_contenu", "objets", "poser_contenu", "rattacher_comptes", "supprimer", "visible"]
