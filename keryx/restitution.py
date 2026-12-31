"""Réversibilité d'un client (PDIS IV.5.2.b et f) : restitution de ses données, puis destruction complète.

Export : une archive ZIP remise au client. Elle ne contient que ce que le client voit déjà dans l'API et sur son
portail : ses fichiers sont construits à partir de la projection client (`projection.py`, ADR-0027), ligne par ligne
(`visible`) et colonne par colonne (`COLONNES`). S'y trouvent donc sa fiche client (réglages Wazuh réduits à des valeurs
témoins), ses tickets, les commentaires et les événements du registre qui lui sont visibles, les pièces qui lui sont
visibles et leurs horodatages, les mesures d'endiguement, les actions qui lui sont demandées, les éléments relevés, son
parc d'agents Wazuh, les notifications qui lui ont été adressées et les personnes nommées dans ces lignes. S'y ajoutent
deux fichiers hors projection : ses alertes brutes, qui viennent de son système et lui appartiennent, et les entrées du
journal d'audit qui le concernent, filtrées par `_journal`. Un manifeste donne l'empreinte SHA-256 de chaque fichier.

N'y figurent pas (ADR-0039, décision 11) : les colonnes du ticket réservées à l'équipe (bloc PRIS, synthèse et retour
d'expérience, classification ISI, acquittement, astreinte, escalade), les commentaires internes, ceux de l'analyse
automatique et les retours d'évaluation, les événements internes du registre, les pièces non visibles du client et
leur contenu, la chaîne de possession, les recherches d'empreintes sur VirusTotal, les notifications d'astreinte et
d'escalade, les liens entre tickets, le registre de crise, les modèles de l'équipe, le contexte du client écrit par l'équipe (ADR-0053), les tables de l'analyse
automatique (texte envoyé au modèle, logs collés, évaluations), ni aucun secret (identifiants des connecteurs, clés
d'API). Le contenu d'une pièce visible n'est joint que si le client peut le télécharger (ni quarantaine, ni preuve
externe, ni pièce restituée ou détruite). Toutes ces données sont en revanche détruites avec le client, et comptées
dans la simulation comme au journal d'audit.

Destruction : suppression de toutes les données du client, fichiers des pièces compris ; ses comptes Client sont
désactivés. Elle exige un export préalable inscrit au journal d'audit. Le journal d'audit, chaîné, est conservé : il
ne contient que des références (voir `docs/conformite/couverture-pdis.md`).
"""
from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import date, datetime

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session as DbSession

from . import __version__, audit, projection
from . import attachments as att
from .config import Settings
from .ids import rfc3339, utcnow
from .models import (
    ActionClient,
    AnalyseLlm,
    AlerteAAttribuer,
    ApiKey,
    Attachment,
    AuditEntry,
    AuditExport,
    AuditPortail,
    Comment,
    ContexteClient,
    CrisisEntry,
    CustodyEvent,
    EvaluationLlm,
    HashLookup,
    InboxItem,
    LogAnalyse,
    MesureEndiguement,
    Notification,
    Observable,
    Portail,
    PortailMesure,
    RawAlert,
    AlerteEcartee,
    EnvoiRegles,
    Reglage,
    ReglageEvent,
    ReglagePreuve,
    RegleClient,
    SaisieRejouee,
    SyncVersion,
    Template,
    ServeurPartage,
    Tenant,
    Ticket,
    TicketEvent,
    TicketLink,
    Timestamp,
    User,
    UserTenant,
    WazuhAgent,
    WazuhAgentEvent,
)

_SECRET = ("password", "secret", "_enc", "token", "key_hash", "api_key", "_pem")
SOURCE_CLIENT = "humain"            # seule origine de commentaire remise au client : ni « llm », ni « retour »
# Entrées du journal d'audit non remises : analyse automatique, recherches VirusTotal (empreinte cherchée, même en
# échec), astreinte de l'équipe, rafales et contexte client (interne au SOC, ADR-0053). La projection client les exclut ; le journal ne doit pas les redonner.
AUDIT_INTERNE = ("analyse_llm.", "ticket.virustotal_", "astreinte.", "contexte.", "rafale.")
# Fichier de l'archive pour chaque type d'objet de la projection client. Les comptes du client (code d'activation
# haché) et la cloche de l'interface ne sont pas des données à restituer : ils n'ont pas de fichier.
FICHIERS = {
    "ticket": "tickets.json", "personne": "personnes.json", "commentaire": "commentaires.json",
    "evenement": "evenements.json", "piece": "pieces.json", "horodatage": "horodatages.json",
    "mesure": "mesures-endiguement.json", "action": "actions-client.json", "releve": "elements-releves.json",
    "agent": "parc-agents.json", "agent_etat": "parc-evenements.json", "notification": "notifications.json",
}


def _ser(v):
    if isinstance(v, datetime):
        return rfc3339(v)
    if isinstance(v, date):
        return v.isoformat()
    if isinstance(v, bytes):
        return v.hex()
    return v


def _row(o) -> dict:
    return {c.key: _ser(getattr(o, c.key)) for c in o.__table__.columns if not any(s in c.key for s in _SECRET)}


def _rows(db: DbSession, model, *cond) -> list[dict]:
    return [_row(o) for o in db.scalars(select(model).where(*cond))]


def _journal(db: DbSession, tenant: Tenant, refs: dict[str, str], pieces_visibles: dict[str, str]) -> list[dict]:
    """Entrées du journal d'audit remises au client. Chaque action sur un ticket y est inscrite sous « ticket.<action> »
    avec les détails de l'événement : celles qui recopient un événement interne (motif de faux positif, logs ajoutés,
    évaluation d'une analyse…) ne sont pas remises, comme l'événement lui-même. Si une même action a été, sur le même
    ticket, tantôt interne tantôt visible, l'entrée reste mais sans ses détails. Les entrées de l'analyse automatique,
    des recherches VirusTotal et de l'astreinte ne sont pas remises non plus, ni celles qui portent sur une pièce que
    le client ne voit pas (téléchargement et son motif, lecture de la chaîne de possession, analyse antivirus qui en
    donne le nom et l'empreinte). `pieces_visibles` : identifiant et empreinte des pièces visibles du client."""
    internes, visibles = set(), set()
    empreintes = set(pieces_visibles.values())
    for ticket_id, action, visible in db.execute(select(TicketEvent.ticket_id, TicketEvent.action, TicketEvent.visible_client)
                                                 .where(TicketEvent.ticket_id.in_(list(refs)))):
        (visibles if visible else internes).add((refs[ticket_id], action))
    out = []
    for e in db.scalars(select(AuditEntry).where(AuditEntry.tenant_id == tenant.id).order_by(AuditEntry.seq)):
        if e.action.startswith(AUDIT_INTERNE):
            continue
        if e.object_type == "attachment" and e.object_id not in pieces_visibles:
            continue
        if e.action == "antivirus.analyse" and (e.details or {}).get("sha256") not in empreintes:
            continue
        ligne = _row(e)
        if e.action == "ticket.create" and "astreinte" in (e.details or {}):      # astreinte retenue pendant une rafale
            ligne["details"] = {k: v for k, v in e.details.items() if k != "astreinte"}
        if e.object_type == "ticket" and e.action.startswith("ticket."):
            cle = (e.object_id, e.action[len("ticket."):])
            if cle in internes and cle not in visibles:
                continue
            if cle in internes:
                ligne["details"] = {"masque": True}
        out.append(ligne)
    return out


def export_client(db: DbSession, settings: Settings, tenant: Tenant, out) -> dict:
    """Écrit l'archive du client dans `out` (fichier binaire). Renvoie les comptes par nature de donnée."""
    # Tout vient de la projection client : mêmes lignes et mêmes colonnes que ce que le client lit dans l'API et sur
    # son portail. Ce que la projection exclut (colonnes internes du ticket, pièces non visibles, notifications
    # d'astreinte…) ne peut donc pas entrer ici par oubli.
    projete: dict[str, list[dict]] = {nom: [] for nom in FICHIERS.values()}
    client = {}
    for kind, _, ligne in projection.objets(db, tenant):
        if kind == "client":
            client = ligne
        elif kind in FICHIERS:
            projete[FICHIERS[kind]].append(ligne)
    refs = {t["id"]: t["ref"] for t in projete["tickets.json"]}
    # La projection ne porte pas l'origine d'un commentaire : ceux de l'analyse automatique et les retours d'évaluation
    # sont écartés ici, même si l'un d'eux était un jour marqué visible.
    ecartes = set(db.scalars(select(Comment.id).where(Comment.ticket_id.in_(list(refs)), Comment.source != SOURCE_CLIENT)))
    projete["commentaires.json"] = [c for c in projete["commentaires.json"] if c["id"] not in ecartes]
    visibles = {p["id"]: p["sha256"] for p in projete["pieces.json"]}
    pieces = [a for a in db.scalars(select(Attachment).where(Attachment.tenant_id == tenant.id)) if a.id in visibles]
    data = {
        "client.json": client,
        **projete,
        # Hors projection, mais au client : les alertes viennent de son système ; le journal est filtré par _journal.
        "alertes-brutes.json": _rows(db, RawAlert, RawAlert.tenant_id == tenant.id),
        # Alertes écartées par une exception de Keryx (ADR-0040, lot 6) : elles viennent aussi de son système.
        "alertes-ecartees.json": [{k: v for k, v in x.items() if k in ("id", "wazuh_id", "sha256", "received_at", "payload")}
                                  for x in _rows(db, AlerteEcartee, AlerteEcartee.tenant_id == tenant.id)],
        "journal-audit.json": _journal(db, tenant, refs, visibles),
    }
    manifeste = {"client": tenant.key, "nom": tenant.name, "genere_le": rfc3339(utcnow()), "keryx": __version__,
                 "fichiers": {}, "comptes": {k: (len(v) if isinstance(v, list) else 1) for k, v in data.items()}}
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, content in data.items():
            raw = json.dumps(content, ensure_ascii=False, indent=1).encode("utf-8")
            z.writestr(name, raw)
            manifeste["fichiers"][name] = hashlib.sha256(raw).hexdigest()
        manquantes = []
        for a in pieces:
            # Même règle que le téléchargement par le client : ni preuve externe (conservée hors de Keryx), ni fichier
            # isolé, ni pièce restituée ou détruite. La ligne du registre, elle, est dans pieces.json.
            if not projection.contenu_projete(a):
                continue
            try:
                content = projection.lire_contenu(settings, a)
            except (OSError, Exception):  # noqa: BLE001 - une pièce illisible est signalée, l'export continue
                manquantes.append(a.id)
                continue
            name = f"pieces/{a.id}-{att.safe_filename(a.filename)}"
            z.writestr(name, content)
            manifeste["fichiers"][name] = hashlib.sha256(content).hexdigest()
        manifeste["pieces_illisibles"] = manquantes
        z.writestr("manifeste.json", json.dumps(manifeste, ensure_ascii=False, indent=1))
    return manifeste["comptes"] | {"pieces_illisibles": len(manquantes)}


def export_bytes(db: DbSession, settings: Settings, tenant: Tenant, actor: str) -> tuple[bytes, str]:
    buf = io.BytesIO()
    comptes = export_client(db, settings, tenant, buf)
    content = buf.getvalue()
    digest = hashlib.sha256(content).hexdigest()
    audit.record(db, actor, "client.export", "tenant", tenant.key, tenant.id,
                 {"sha256": digest, "octets": len(content), "tickets": comptes["tickets.json"]})
    return content, digest


def proces_verbal(db: DbSession, tenant: Tenant) -> dict:
    """Procès-verbal de destruction (PRIS VI.8.d) : identification précise de ce qui va être détruit, avant la
    destruction ; la date et le mode sont ajoutés quand elle est faite."""
    tickets = db.scalars(select(Ticket).where(Ticket.tenant_id == tenant.id).order_by(Ticket.seq)).all()
    pieces = db.scalars(select(Attachment).where(Attachment.tenant_id == tenant.id)).all()
    mesures = db.scalars(select(MesureEndiguement).where(MesureEndiguement.tenant_id == tenant.id)).all()
    refs = {t.id: t.ref for t in tickets}
    return {"client": tenant.key, "nom": tenant.name,
            "tickets": [{"ref": t.ref, "titre": t.title, "detecte_le": rfc3339(t.detected_at)} for t in tickets],
            "pieces": [{"id": a.id, "fichier": a.filename, "sha256": a.sha256, "ticket": refs.get(a.ticket_id),
                        "stockee": bool(a.storage_name)} for a in pieces],
            "mesures_endiguement": [{"id": m.id, "ticket": refs.get(m.ticket_id), "libelle": m.libelle,
                                     "etat": m.etat, "decision_par": m.decision_par} for m in mesures]}


def destroy_client(db: DbSession, settings: Settings, tenant: Tenant, actor: str, dry_run: bool = True,
                   sans_export: bool = False) -> dict:
    """Détruit toutes les données du client (PDIS IV.5.2.f). Simulation par défaut ; exige un export préalable."""
    exporte = db.scalars(select(AuditEntry).where(AuditEntry.action == "client.export",
                                                  AuditEntry.tenant_id == tenant.id)).first()
    if exporte is None and not sans_export:
        raise ValueError("Aucun export de ce client n'est inscrit au journal d'audit : exporter avant de détruire.")
    # Alertes d'un serveur partagé sans client certain (ADR-0056) : elles sont peut-être à lui, peut-être à un autre.
    # Personne d'autre qu'un manager ne peut le dire : à attribuer ou écarter avant de détruire.
    # Une clé partagée encore active recevrait les alertes de ses agents et les montrerait aux autres clients.
    partages = db.scalars(select(ServeurPartage).where(ServeurPartage.clients.contains(tenant.id))).all()
    du_partage = AlerteAAttribuer.serveur_id.in_([s.id for s in partages])
    if actives := [s.name for s in partages if not s.revoked]:
        if not dry_run:
            raise ValueError(f"Clé de serveur Wazuh partagé encore active pour ce client ({', '.join(actives)}) : retirer ses agents "
                             "du serveur, créer une clé pour les clients restants, puis révoquer l'ancienne.")
    a_trancher = db.scalar(select(func.count()).select_from(AlerteAAttribuer).where(
        du_partage, AlerteAAttribuer.ecartee_at.is_(None))) or 0
    if a_trancher and not dry_run:
        raise ValueError(f"{a_trancher} alerte(s) d'un serveur Wazuh partagé peuvent être à ce client : les attribuer ou les "
                         "écarter avant de détruire.")
    ids = list(db.scalars(select(Ticket.id).where(Ticket.tenant_id == tenant.id)))
    refs = list(db.scalars(select(Ticket.ref).where(Ticket.tenant_id == tenant.id)))
    pieces = db.scalars(select(Attachment).where(Attachment.tenant_id == tenant.id)).all()
    piece_ids = [a.id for a in pieces]
    analyses = select(AnalyseLlm.id).where(AnalyseLlm.tenant_id == tenant.id)
    plan = [
        # Analyse automatique (ADR-0039) : jamais exportée, détruite et comptée ici. Les évaluations d'abord (elles
        # dépendent des analyses), le tout avant les commentaires et les tickets.
        ("evaluations_llm", EvaluationLlm, EvaluationLlm.analyse_id.in_(analyses)),
        ("analyses_llm", AnalyseLlm, AnalyseLlm.tenant_id == tenant.id),
        ("logs_analyse", LogAnalyse, LogAnalyse.tenant_id == tenant.id),
        ("chaine_de_possession", CustodyEvent, CustodyEvent.attachment_id.in_(piece_ids)),
        ("recherches_empreintes", HashLookup, HashLookup.tenant_id == tenant.id),
        ("pieces", Attachment, Attachment.tenant_id == tenant.id),
        ("alertes_brutes", RawAlert, RawAlert.tenant_id == tenant.id),
        ("elements_releves", Observable, Observable.tenant_id == tenant.id),
        ("commentaires", Comment, Comment.ticket_id.in_(ids)),
        ("evenements", TicketEvent, TicketEvent.ticket_id.in_(ids)),
        ("actions_client", ActionClient, ActionClient.tenant_id == tenant.id),
        ("liens", TicketLink, TicketLink.tenant_id == tenant.id),
        ("crise", CrisisEntry, CrisisEntry.tenant_id == tenant.id),
        ("mesures_endiguement", MesureEndiguement, MesureEndiguement.tenant_id == tenant.id),
        ("notifications", Notification, Notification.tenant_id == tenant.id),
        ("boites_de_reception", InboxItem, InboxItem.ticket_ref.in_(refs)),
        ("horodatages", Timestamp, Timestamp.tenant_id == tenant.id),
        # Réglages des règles (ADR-0040) : internes, jamais exportés ; avant les tickets qu'ils citent en preuve.
        ("alertes_ecartees", AlerteEcartee, AlerteEcartee.tenant_id == tenant.id),
        ("envois_regles", EnvoiRegles, EnvoiRegles.tenant_id == tenant.id),
        ("reglages_preuves", ReglagePreuve, ReglagePreuve.reglage_id.in_(select(Reglage.id).where(Reglage.tenant_id == tenant.id))),
        ("reglages_historique", ReglageEvent, ReglageEvent.reglage_id.in_(select(Reglage.id).where(Reglage.tenant_id == tenant.id))),
        ("reglages", Reglage, Reglage.tenant_id == tenant.id),
        ("tickets", Ticket, Ticket.tenant_id == tenant.id),
        ("regles", RegleClient, RegleClient.tenant_id == tenant.id),     # catalogue interne (ADR-0040), jamais exporté
        ("parc_evenements", WazuhAgentEvent, WazuhAgentEvent.tenant_id == tenant.id),
        ("parc_agents", WazuhAgent, WazuhAgent.tenant_id == tenant.id),
        ("modeles", Template, Template.tenant_id == tenant.id),
        ("contexte", ContexteClient, ContexteClient.tenant_id == tenant.id),     # interne (ADR-0053), jamais exporté
        ("cles_api", ApiKey, ApiKey.tenant_id == tenant.id),
        ("alertes_a_attribuer", AlerteAAttribuer, du_partage),
        # Portail séparé (ADR-0037) : suivi dans la console. La machine du portail est à détruire à part.
        ("portail_versions", SyncVersion, SyncVersion.tenant_id == tenant.id),
        ("portail_saisies_rejouees", SaisieRejouee, SaisieRejouee.tenant_id == tenant.id),
        ("portail_journal", AuditPortail, AuditPortail.tenant_id == tenant.id),
        ("portail_disponibilite", PortailMesure, PortailMesure.tenant_id == tenant.id),
        ("portail", Portail, Portail.tenant_id == tenant.id),
    ]
    comptes = {nom: db.scalar(select(func.count()).select_from(model).where(cond)) or 0 for nom, model, cond in plan}
    clients = [u for u in db.scalars(select(User).join(UserTenant, UserTenant.user_id == User.id)
                                     .where(UserTenant.tenant_id == tenant.id, User.role == "client"))]
    comptes["comptes_client_desactives"] = len(clients)
    if dry_run:
        return comptes
    for s in partages:
        s.clients = ",".join(c for c in s.clients.split(",") if c != tenant.id)
    for a in pieces:
        if a.storage_name:
            for quarantaine in (False, True):
                try:
                    att.destroy(settings, a.storage_name, quarantaine)
                except Exception:  # noqa: BLE001 - fichier déjà absent : la destruction continue
                    pass
    for _, model, cond in plan:
        db.execute(delete(model).where(cond).execution_options(synchronize_session=False))
    # Curseurs d'export du journal du portail (keryx/export_audit.py) : sans objet une fois ce journal détruit.
    db.execute(delete(AuditExport).where(AuditExport.cible.like(f"portail:{tenant.id}:%"))
               .execution_options(synchronize_session=False))
    for u in clients:
        u.active = False
    db.execute(delete(UserTenant).where(UserTenant.tenant_id == tenant.id))
    db.execute(update(Tenant).where(Tenant.id == tenant.id).values(
        astreinte_canal_id=None, escalade_canal_id=None, notif_secours_canal_id=None))
    key = tenant.key
    db.execute(delete(Tenant).where(Tenant.id == tenant.id))
    audit.record(db, actor, "client.destruction", "tenant", key, None, comptes)
    return comptes
