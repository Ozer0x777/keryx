"""Serveur Wazuh partagé entre plusieurs clients, séparés par groupe d'agents (ADR-0056).

Un tel serveur a une seule clé d'ingestion. Ses clients sont ceux dont l'API Wazuh a son adresse, plus ceux qu'il a eus depuis
la création de la clé ; l'Admin impose déjà à
chacun un groupe propre, jamais « default » (ADR-0030). Le client d'une alerte se déduit de l'agent :

- Wazuh 4.x : l'alerte ne porte pas les groupes. L'agent est cherché, par numéro ET par nom, dans le parc relevé chez
  chaque client du serveur ; s'il est passé par un autre client, la date de l'alerte doit être celle du client actuel ;
- Wazuh 5 : l'alerte porte `wazuh.agent.groups`, écrit par le manager.

Un seul client possible : l'alerte est la sienne. Sinon Keryx ne devine jamais : elle est gardée « à attribuer », retentée
après chaque relevé du parc, montrée aux managers affectés à tous les clients du serveur. [PDIS IV.3.8.g ; PRIS IV.3.d]
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session as DbSession

from . import alerte_wazuh, astreinte, audit, portee
from .alerte_wazuh import AlertRejected
from .config import Settings
from .db import verrouiller_ligne
from .ids import as_utc, utcnow
from .ingest import IngestResult, brute, ingest_alert
from .models import (AlerteAAttribuer, AlerteEcartee, Notification, RawAlert, ServeurPartage, Tenant, WazuhAgent,
                     WazuhAgentEvent)
from .notify import immediat, send_pending
from .reglages import CRITICITES_PROTEGEES

log = logging.getLogger("keryx.serveurs")

SERVEUR, SANS_GROUPE, PLUSIEURS, INCONNU, NOM, ANCIEN, DEPLACE, RETIRE, SEUIL, MANUEL = (
    "serveur", "sans_groupe", "plusieurs_clients", "agent_inconnu", "nom_different", "releve_ancien", "agent_deplace", "client_retire",
    "sous_threshold", "attribution")
GROUPES_LUS = 20                      # groupes gardés par le relevé (wazuh_agents.normalize)
RELEVE_MAX = timedelta(hours=24)      # au-delà, le parc relevé ne prouve plus à qui est un agent
REPRISE_MAX = 500                     # alertes reprises à chaque passage
ENTRE_ANNONCES = timedelta(minutes=15)


def tous_les_clients(db: DbSession, api_url: str) -> list[Tenant]:
    """Clients reliés aujourd'hui à ce serveur, groupe réglé ou non."""
    return list(db.scalars(select(Tenant).where(Tenant.wazuh_api_url == api_url).order_by(Tenant.key)).all())


def concernes(db: DbSession, serveur: ServeurPartage) -> list[Tenant]:
    """Clients à qui une alerte de cette clé peut être : ceux d'aujourd'hui et tous ceux que la clé a connus. Un client retiré
    des réglages a peut-être encore des agents sur le manager : il reste concerné tant que cette clé sert."""
    connus = [c for c in serveur.clients.split(",") if c]
    return list(db.scalars(select(Tenant).where(or_(Tenant.id.in_(connus), Tenant.wazuh_api_url == serveur.api_url))
                           .order_by(Tenant.key)).all())


def retenir(db: DbSession, serveur: ServeurPartage) -> None:
    """Inscrit sur la clé les clients d'aujourd'hui. Ligne verrouillée par l'appelant ; la liste ne fait que grandir."""
    serveur.clients = ",".join(sorted({t.id for t in concernes(db, serveur)}))


def rattacher(db: DbSession, api_url: str | None) -> None:
    """Un client vient d'être relié à cette adresse : ses clés partagées le retiennent."""
    if api_url:
        db.flush()
        for i in db.scalars(select(ServeurPartage.id).where(ServeurPartage.api_url == api_url).order_by(ServeurPartage.id)).all():
            retenir(db, verrouiller_ligne(db, ServeurPartage, i))


def _instant(a: alerte_wazuh.Alerte) -> datetime | None:
    try:
        d = datetime.fromisoformat(a.horodatage)
    except ValueError:
        return None
    return d if d.tzinfo else None


def client_de(db: DbSession, serveur: ServeurPartage, a: alerte_wazuh.Alerte, now: datetime,
              dater: bool = True) -> tuple[Tenant | None, str]:
    """(client, "") quand un seul est possible ; sinon (None, raison). `dater` faux : sans regarder la date de l'alerte."""
    if a.agent_id in ("", "000"):
        return None, SERVEUR          # le serveur lui-même : ses alertes peuvent nommer les machines de tous ses clients
    connus = [t for t in concernes(db, serveur) if t.wazuh_api_group and t.wazuh_api_group != "default"]

    def seul(groupes) -> tuple[Tenant | None, str]:
        """Le client de ces groupes d'agent. Le groupe d'un second client, même retiré du serveur, suffit à douter."""
        cibles = [t for t in connus if t.wazuh_api_group in groupes]
        if len(cibles) != 1:
            return None, PLUSIEURS if cibles else SANS_GROUPE
        return (cibles[0], "") if cibles[0].wazuh_api_url == serveur.api_url else (None, RETIRE)

    if a.format == alerte_wazuh.FORMAT_5:
        groupes = alerte_wazuh.valeur(a.corps, "wazuh.agent.groups")
        groupes = [groupes] if isinstance(groupes, str) else groupes if isinstance(groupes, list) else []
        return seul([g for g in groupes if isinstance(g, str)])

    lignes = db.scalars(select(WazuhAgent).where(WazuhAgent.tenant_id.in_([t.id for t in connus]),
                                                 WazuhAgent.agent_id == a.agent_id)).all()
    presentes = [x for x in lignes if x.missed == 0]
    if not presentes:
        return None, INCONNU          # jamais vu, ou absent d'un seul relevé : retenté au suivant, date de l'alerte à l'appui
    if len(presentes) > 1:
        return None, PLUSIEURS
    ligne = presentes[0]
    if len(ligne.groups or []) >= GROUPES_LUS:
        return None, PLUSIEURS        # liste peut-être coupée par le relevé : un autre client a pu en tomber
    client, raison = seul(ligne.groups or [])
    if client is None:
        return None, raison
    if client.id != ligne.tenant_id:
        return None, DEPLACE
    releve = as_utc(client.wazuh_agents_polled_at)
    if releve is None or releve < now - RELEVE_MAX:
        return None, ANCIEN
    if ligne.name != a.agent_name:
        return None, NOM              # numéro réattribué, ou alerte d'un autre manager
    if len(lignes) > 1:
        return None, DEPLACE          # un autre client vient de le perdre : à qui était l'alerte ?
    # L'agent a-t-il été chez un autre client de ce manager ? Alors seule une alerte plus récente que ce passage est au
    # client actuel : une alerte restée en file, ou en attente ici, date peut-être d'avant.
    ailleurs = db.scalar(select(func.max(WazuhAgentEvent.at)).where(
        WazuhAgentEvent.tenant_id.in_([t.id for t in concernes(db, serveur) if t.id != client.id]),
        WazuhAgentEvent.agent_id == a.agent_id, WazuhAgentEvent.source == serveur.api_url))
    if ailleurs is not None and dater:
        depuis, quand = max(as_utc(ailleurs), as_utc(ligne.premier_releve_at) or as_utc(ailleurs)), _instant(a)
        if quand is None or quand < depuis:
            return None, DEPLACE
    return client, ""


def deja_recue(db: DbSession, serveur: ServeurPartage, a: alerte_wazuh.Alerte, sauf: str | None = None) -> bool:
    """Alerte déjà gardée « à attribuer », ou déjà chez un client du serveur autre que `sauf` : le manager la renvoie, et
    l'agent a pu changer de groupe entre-temps."""
    if not a.wazuh_id:
        return False

    def meme(modele):
        return (modele.wazuh_id == a.wazuh_id, *([or_(modele.origine.is_(None), modele.origine == a.origine)] if a.origine else []))

    memes = select(ServeurPartage.id).where(ServeurPartage.api_url == serveur.api_url)
    if db.scalar(select(AlerteAAttribuer.id).where(AlerteAAttribuer.serveur_id.in_(memes), *meme(AlerteAAttribuer)).limit(1)):
        return True
    ids = [t.id for t in concernes(db, serveur) if t.id != sauf]
    return any(db.scalar(select(m.id).where(m.tenant_id.in_(ids), *meme(m)).limit(1)) for m in (RawAlert, AlerteEcartee))


def garder(db: DbSession, serveur_id: str, a: alerte_wazuh.Alerte, alerte, criticite: str, raison: str) -> str:
    """Garde une alerte sans client certain. Rend « a_attribuer », ou « duplicate » si elle est déjà connue."""
    serveur = verrouiller_ligne(db, ServeurPartage, serveur_id)
    retenir(db, serveur)
    if deja_recue(db, serveur, a):
        return "duplicate"
    raw, empreinte = brute(alerte)
    db.add(AlerteAAttribuer(
        serveur_id=serveur.id, raison=raison, format_alerte=a.format, agent_id=a.agent_id[:32], agent_name=a.agent_name[:200],
        rule_id=a.rule_id[:64], rule_description=a.description[:500], criticite=criticite, wazuh_id=a.wazuh_id, origine=a.origine,
        sha256=empreinte, payload=raw))
    return "a_attribuer"


def remettre(db: DbSession, settings: Settings, ligne: AlerteAAttribuer, client: Tenant, acteur: str) -> IngestResult:
    """Fait entrer l'alerte chez son client par le chemin ordinaire, puis la retire de la liste, sauf si l'ingestion l'ignore
    (threshold d'entrée relevé depuis) : elle n'existerait plus nulle part. Transaction de l'appelant, ligne verrouillée."""
    try:
        alerte = json.loads(ligne.payload)
    except (ValueError, RecursionError):
        raise AlertRejected("Alerte illisible en base : elle ne peut pas être attribuée, seulement écartée.") from None
    resultat = ingest_alert(db, settings, client, alerte, actor=acteur)
    if resultat.status == "ignored":
        return resultat
    audit.record(db, acteur, "alerte.attribuee", "tenant", client.key, client.id,
                 {"alert_sha256": ligne.sha256, "agent": ligne.agent_name, "rule_id": ligne.rule_id, "raison": ligne.raison,
                  "resultat": resultat.status, "ticket": resultat.ticket.ref if resultat.ticket else None})
    db.delete(ligne)
    return resultat


def reprendre(session_factory, settings: Settings) -> int:
    """Après un relevé du parc : les alertes dont l'agent est maintenant reconnu rejoignent leur client. Une alerte plus
    ancienne que l'arrivée de l'agent chez ce client reste au manager, définitivement (DEPLACE)."""
    A, faites, notifs = AlerteAAttribuer, 0, []
    ouvertes = (A.ecartee_at.is_(None), A.format_alerte == alerte_wazuh.FORMAT_4, A.raison.not_in((SERVEUR, DEPLACE, SEUIL)))
    with portee.session_systeme(session_factory, "alertes à attribuer : reprise") as db:
        now, ids = utcnow(), []
        for serveur_id, agent_id, nom in db.execute(select(A.serveur_id, A.agent_id, A.agent_name).where(*ouvertes).distinct()).all():
            essai = alerte_wazuh.Alerte(format=alerte_wazuh.FORMAT_4, corps={}, agent_id=agent_id, agent_name=nom)
            if client_de(db, db.get(ServeurPartage, serveur_id), essai, now, dater=False)[0] is not None and len(ids) < REPRISE_MAX:
                ids += db.scalars(select(A.id).where(A.serveur_id == serveur_id, A.agent_id == agent_id, A.agent_name == nom, *ouvertes)
                                  .order_by(A.criticite.in_(CRITICITES_PROTEGEES).desc(), A.received_at).limit(REPRISE_MAX - len(ids))).all()
        db.rollback()
        for ident in ids:
            try:
                ligne = verrouiller_ligne(db, A, ident)
                if ligne is None or ligne.ecartee_at is not None:
                    db.rollback()
                    continue
                client, raison = client_de(db, db.get(ServeurPartage, ligne.serveur_id), alerte_wazuh.lire(json.loads(ligne.payload)), now)
                if client is None:
                    ligne.raison = raison
                    db.commit()
                    continue
                r = remettre(db, settings, ligne, client, "keryx")
                if r.status == "ignored":
                    ligne.raison = SEUIL      # laissée au manager : elle prendrait la place des autres à chaque passage
                envois = [n.id for n in r.notifications if n.status in ("en_attente", "sans_destinataire")]
                db.commit()
                notifs += envois
                faites += r.status != "ignored"
            except Exception:  # noqa: BLE001 - une alerte en échec reste dans la liste, sans arrêter les autres
                db.rollback()
                log.exception("Alerte à attribuer non reprise")
    if a_envoyer := immediat(settings, notifs):
        send_pending(session_factory, settings, a_envoyer)
    return faites


def annoncer(db: DbSession, settings: Settings, now: datetime) -> list[Notification]:
    """Tâche on-call : alertes High ou Critical sans client reconnu, arrivées depuis la dernière annonce. Un message au plus
    par quart d'heure et par serveur, une transaction par serveur (sa ligne, puis le journal d'audit), sur le canal d'un de ses clients. L'équipe de ce seul client le lit au registre : ni
    client, ni machine, ni serveur, ni nombre."""
    A, out = AlerteAAttribuer, []
    for s in db.scalars(select(ServeurPartage).where(ServeurPartage.id.in_(
            select(A.serveur_id).where(A.ecartee_at.is_(None), A.criticite.in_(CRITICITES_PROTEGEES))))).all():
        depuis = as_utc(s.annonce_at)
        if depuis and depuis > now - ENTRE_ANNONCES:
            continue
        conditions = [A.serveur_id == s.id, A.ecartee_at.is_(None), A.criticite.in_(CRITICITES_PROTEGEES)]
        if depuis:
            conditions.append(A.received_at > depuis)
        n = db.scalar(select(func.count()).select_from(A).where(*conditions)) or 0      # pour le seul journal d'audit
        attente = ServeurPartage.annonce_at.is_(None) if depuis is None else ServeurPartage.annonce_at == s.annonce_at
        if not n or not db.execute(update(ServeurPartage).where(ServeurPartage.id == s.id, attente).values(annonce_at=now)
                                   .execution_options(synchronize_session=False)).rowcount:
            continue
        audit.record(db, "keryx", "alertes.a_attribuer", "serveur", s.name, None, {"nombre": n})
        for t in concernes(db, s):
            envoi = astreinte.queue_client(db, t, astreinte.message_a_attribuer(settings), MANUEL) if t.astreinte_active else None
            if envoi is not None:
                out.append(envoi)
                break
        db.commit()
    return out


def visibles(db: DbSession, tenant_ids: set[str]) -> list[str]:
    """Serveurs dont TOUS les clients concernés sont ceux du compte : l'alerte peut être à n'importe lequel."""
    out = []
    for s in db.scalars(select(ServeurPartage)).all():
        ids = {t.id for t in concernes(db, s)}
        if ids and ids <= tenant_ids:
            out.append(s.id)
    return out


def compter(db: DbSession, user) -> dict:
    """Pour le bandeau du manager : alertes à attribuer qu'il peut traiter."""
    if user.role != "manager":
        return {"nombre": 0, "graves": 0}
    A = AlerteAAttribuer
    with portee.systeme(db, "alertes à attribuer : décompte du manager"):
        voir = visibles(db, {t.id for t in user.tenants})
        par = dict(db.execute(select(A.criticite, func.count()).where(A.serveur_id.in_(voir), A.ecartee_at.is_(None))
                              .group_by(A.criticite)).all()) if voir else {}
    return {"nombre": sum(par.values()), "graves": sum(n for c, n in par.items() if c in CRITICITES_PROTEGEES)}
