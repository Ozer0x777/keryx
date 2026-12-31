"""Astreinte de l'équipe et escalade (ADR-0032, partie 2).

Un ticket ouvert d'une criticité choisie par le manager prévient le canal d'astreinte du client ; sans action humaine
de l'équipe au bout du délai réglé pour cette criticité, Keryx prévient une fois le canal d'escalade, puis s'arrête.
Les canaux sont déclarés par l'Admin (webhook JSON générique, webhook Mattermost / Slack, webhook Microsoft Teams par
l'application Workflows, courriel de l'équipe).

Envoi borné, même règle de sortie que le connecteur Wazuh (ADR-0021) :
- HTTPS uniquement, pas d'identifiants dans l'URL, aucune redirection suivie, aucun mandataire d'environnement ;
- le nom est résolu ici, chaque adresse est contrôlée (boucle locale, lien local, métadonnées, multidiffusion,
  réservées : refusées), et la connexion part vers l'adresse contrôlée ; les adresses privées sont acceptées (un
  Mattermost interne) ;
- délai court, réponse lue et bornée, seul le code de réponse est retenu : Keryx ne prétend pas savoir si le message a
  été lu.
Minimisation : le message porte la référence, le client, la criticité et le lien ; le titre seulement si le canal le
prévoit. L'adresse d'un webhook (qui contient souvent son jeton) et le secret de signature sont chiffrés au repos.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import re
import smtplib
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlencode, urlsplit

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session as DbSession

from . import audit, barriere, boite_envoi, portee, sortie_http
from .config import Settings
from .ids import as_utc, rfc3339, utcnow
from .models import OnCallChannel, Notification, Tenant, Ticket, TicketEvent
from .security import SecretBox
from .severity import niveau
from .wazuh_context import address_refusal

log = logging.getLogger("keryx.astreinte")

KINDS = ("webhook_json", "webhook_mattermost", "webhook_teams", "email")
CRITICITES = ("Critique", "Élevée", "Moyenne", "Faible")
DELAIS_DEFAUT = {"Critique": 15, "Élevée": 30, "Moyenne": 60, "Faible": 120}
OPEN = ("nouveau", "en_evaluation", "en_reponse")
TIMEOUT_S = 10
MAX_RESPONSE_BYTES = 64 * 1024
MAX_ATTEMPTS = 5

_EMAIL = re.compile(r"^[^@\s<>\"',;]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$")


class ChannelError(ValueError):
    """Réglage de canal refusé (message affichable)."""


class DeliveryError(Exception):
    def __init__(self, reason: str, http_status: int | None = None):
        super().__init__(reason)
        self.reason, self.http_status = reason, http_status


# ---------------------------------------------------------------- réglages
@dataclass(frozen=True)
class Webhook:
    host: str
    port: int
    target: str          # chemin et requête

    @property
    def label(self) -> str:
        return f"https://{self.host}{'' if self.port == 443 else f':{self.port}'}/…"


def parse_webhook(value: str) -> Webhook:
    v = (value or "").strip()
    if not v or len(v) > 1000:
        raise ChannelError("Adresse du webhook vide ou trop longue (1000 caractères maximum).")
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in v):
        raise ChannelError("L'adresse du webhook contient un espace ou un caractère de contrôle.")
    if not v.isascii():      # une ligne de requête HTTP est en ASCII : accepté ici, le canal serait inutilisable à l'envoi
        raise ChannelError("L'adresse du webhook contient un caractère non ASCII : l'écrire encodé en pourcent "
                           "(par exemple %C3%A9 pour é).")
    u = urlsplit(v)
    if u.scheme != "https":
        raise ChannelError("Le webhook doit être en HTTPS.")
    if u.username or u.password or "@" in u.netloc:
        raise ChannelError("Pas d'identifiants dans l'adresse du webhook.")
    if u.fragment:
        raise ChannelError("Pas de fragment (#) dans l'adresse du webhook.")
    host = (u.hostname or "").rstrip(".")
    try:
        port = u.port or 443
    except ValueError as exc:
        raise ChannelError("Port du webhook invalide.") from exc
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME.match(host):
            raise ChannelError("Nom d'hôte du webhook invalide.")
    target = (u.path or "/") + (f"?{u.query}" if u.query else "")
    return Webhook(host, port, target)


def check_target(kind: str, target: str) -> str:
    """Contrôle l'adresse d'un canal et renvoie son libellé affichable (jamais l'adresse complète d'un webhook)."""
    if kind not in KINDS:
        raise ChannelError(f"Type de canal attendu parmi : {', '.join(KINDS)}.")
    if kind == "email":
        t = (target or "").strip()
        if not _EMAIL.match(t):
            raise ChannelError("Adresse mail de l'équipe invalide.")
        return t
    return parse_webhook(target).label


# ---------------------------------------------------------------- messages
def message(settings: Settings, motif: str, ticket: Ticket, tenant: Tenant, channel: OnCallChannel,
            delai_min: int | None = None) -> dict:
    """Contenu minimal : référence, client, criticité, lien ; le titre si le canal le prévoit."""
    link = f"{settings.public_url}/tickets/{ticket.ref}"
    crit = ticket.criticite_initiale
    if motif == "escalade":
        subject = f"[Keryx] ESCALATION {ticket.ref} ({niveau(crit)}, {tenant.key}) : sans prise en charge depuis {delai_min} min"
        text = (f"[Keryx] ESCALATION : ticket {ticket.ref} ({niveau(crit)}, client {tenant.key}) sans prise en charge depuis "
                f"{delai_min} min. {link}")
    else:
        subject = f"[Keryx] On-call {ticket.ref} ({niveau(crit)}, {tenant.key}) : nouveau ticket"
        text = f"[Keryx] On-call : nouveau ticket {ticket.ref} ({niveau(crit)}, client {tenant.key}). {link}"
    data = {"type": f"keryx.{motif}", "ticket": ticket.ref, "client": tenant.key, "criticite": crit, "url": link}
    if motif == "escalade":
        data["delai_minutes"] = delai_min
    if channel.include_title:
        text += f"\n{ticket.title}"
        data["titre"] = ticket.title
    return {"subject": subject, "text": text, "data": data}


def teams_card(msg: dict) -> dict:
    """Carte adaptative attendue par un flux Microsoft Teams Workflows (« Publier dans un canal à la réception d'une
    requête webhook ») ; les anciens connecteurs Office 365 sont retirés par Microsoft."""
    title, _, rest = msg["text"].partition(" : ")
    url = msg["data"].get("url")
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
            "body": [{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True},
                     {"type": "TextBlock", "text": rest.replace(f" {url}", "") if url else rest, "wrap": True}]}
    if url:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Ouvrir dans Keryx", "url": url}]
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                 "contentUrl": None, "content": card}]}


_BALISAGE = re.compile(r"([\\`*_~\[\]()<>#|!])")


def titre_discussion(titre: str, kind: str) -> str:
    """Titre du ticket rendu inerte pour un canal de discussion. Il vient de la description de la règle, donc de
    l'alerte : tel quel, il pouvait porter une mention (« @channel », « <!here> ») ou un lien Markdown d'hameçonnage
    dans le canal d'astreinte. Une seule ligne ; balisage Markdown échappé ; chevrons en entités pour Mattermost et
    Slack (qui lisent « <…> ») ; arobase suivie d'un espace sans chasse, qui casse toute mention."""
    t = " ".join(str(titre).split())
    if kind == "webhook_mattermost":
        t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _BALISAGE.sub(r"\\\1", t).replace("@", "@\N{ZERO WIDTH SPACE}")


def _pour_discussion(msg: dict, kind: str) -> dict:
    """Message dont le titre du ticket (dernière ligne du texte, si le canal le prévoit) est rendu inerte. Fait à
    l'envoi, et non à la mise en file : un message déjà en file avant la mise à jour est traité aussi, et le webhook
    JSON comme le courriel gardent le titre exact."""
    titre = msg["data"].get("titre") if isinstance(msg.get("data"), dict) else None
    if isinstance(titre, str) and titre and msg["text"].endswith("\n" + titre):
        return {**msg, "text": msg["text"][:-len(titre)] + titre_discussion(titre, kind)}
    return msg


def body_for(kind: str, msg: dict, now) -> bytes:
    if kind in ("webhook_mattermost", "webhook_teams"):
        msg = _pour_discussion(msg, kind)
    if kind == "webhook_mattermost":
        payload = {"text": msg["text"]}       # Mattermost et Slack acceptent ce format de webhook entrant
    elif kind == "webhook_teams":
        payload = teams_card(msg)
    else:
        payload = {**msg["data"], "envoye_le": rfc3339(now)}
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def signature(secret: str, timestamp: str, body: bytes) -> str:
    """HMAC-SHA256 de « horodatage.corps » : le destinataire vérifie l'origine et refuse un message rejoué."""
    return "sha256=" + hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- envoi
def _tls_context(settings: Settings) -> ssl.SSLContext:
    return sortie_http.contexte_tls(fichier_autorites=settings.astreinte_ca_file or None)


def _resolve(hook: Webhook, allow_loopback: bool) -> list[str]:
    try:
        infos = socket.getaddrinfo(hook.host, hook.port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise DeliveryError("nom_introuvable") from exc
    addresses = list(dict.fromkeys(i[4][0] for i in infos))
    if not addresses:
        raise DeliveryError("nom_introuvable")
    for a in addresses:
        if address_refusal(a, allow_loopback):
            raise DeliveryError("adresse_refusee")      # une seule adresse refusée refuse l'envoi
    return addresses


def post(settings: Settings, url: str, body: bytes, headers: dict) -> int:
    """POST HTTPS vers une adresse contrôlée ; renvoie le code de réponse. Aucune redirection n'est suivie."""
    try:
        hook = parse_webhook(url)
    except ChannelError as exc:      # canal enregistré avant un contrôle ajouté depuis : échec d'envoi, tracé comme tel
        raise DeliveryError("adresse_invalide") from exc
    deadline = time.monotonic() + TIMEOUT_S
    ctx = _tls_context(settings)
    adresses = _resolve(hook, settings.astreinte_allow_loopback)
    # Sortie commune (ADR-0042) : connexion vers une adresse déjà contrôlée, requête écrite sans bibliothèque qui
    # résoudrait le nom une seconde fois, suivrait une redirection ou lirait un mandataire dans l'environnement.
    try:
        tls = sortie_http.connecter(hook.host, hook.port, adresses, deadline, ctx)
    except ssl.SSLError as exc:
        raise DeliveryError("tls") from exc
    except OSError as exc:
        raise DeliveryError("delai" if isinstance(exc, TimeoutError) else "injoignable") from exc
    try:
        statut, _, _ = sortie_http.echanger(
            tls, "POST", hook.target, hook.host, hook.port,
            {"Content-Type": "application/json; charset=utf-8", "User-Agent": "Keryx-astreinte", "Connection": "close",
             **headers}, body, deadline, MAX_RESPONSE_BYTES, lire_corps=False)
        return statut
    except sortie_http.RedirectionRefusee as exc:      # jamais suivie : le code 3xx est rendu tel quel, c'est un échec
        return exc.statut
    except sortie_http.ErreurSortie as exc:
        raise DeliveryError("connexion") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise DeliveryError("delai" if isinstance(exc, TimeoutError) else "connexion") from exc
    finally:
        tls.close()


def _send_mail(settings: Settings, to: str, subject: str, body: str) -> None:
    from .notify import _send
    if not settings.smtp_host:
        raise DeliveryError("smtp_absent")
    try:
        _send(settings, to, subject, body)
    except (smtplib.SMTPException, OSError) as exc:
        raise DeliveryError("smtp") from exc


def deliver(settings: Settings, box: SecretBox, channel: OnCallChannel, msg: dict, now=None) -> int | None:
    """Envoie un message sur un canal. Renvoie le code HTTP (webhook) ou None (courriel) ; lève DeliveryError."""
    now = now or utcnow()
    target = box.decrypt(channel.target_enc, f"canal:{channel.id}")
    if channel.kind == "email":
        _send_mail(settings, target, msg.get("subject") or msg["text"].split(" : ", 1)[0], msg["text"])
        return None
    body = body_for(channel.kind, msg, now)
    headers = {}
    if channel.secret_enc and channel.kind == "webhook_json":
        ts = str(int(now.timestamp()))
        headers = {"X-Keryx-Timestamp": ts,
                   "X-Keryx-Signature": signature(box.decrypt(channel.secret_enc, f"canal-secret:{channel.id}"), ts, body)}
    status = post(settings, target, body, headers)
    if not 200 <= status < 300:
        raise DeliveryError("reponse", status)
    return status


# ---------------------------------------------------------------- battement de cœur (partie 3)
GROUPE_BATTEMENT = "keryx_battement"


def essayer(session_factory, settings: Settings, box: SecretBox, canal_id: str, msg: dict) -> dict:
    """Message d'essai sur un canal, sans donnée de ticket, envoyé sans session ouverte. Renvoie le statut, le code
    de réponse du service et, en échec, le motif. Fait par le processus qui porte les sorties : l'API, ou le worker
    en mode worker (keryx/taches.py, demande « essai_canal »)."""
    db = session_factory()
    try:
        channel = db.get(OnCallChannel, canal_id)
        if channel is not None:
            db.expunge(channel)
        db.rollback()
    finally:
        db.close()
    if channel is None:
        return {"statut": "echec", "code": None, "erreur": "canal_inconnu"}
    try:
        return {"statut": "envoye", "code": deliver(settings, box, channel, msg)}
    except DeliveryError as exc:
        return {"statut": "echec", "code": exc.http_status, "erreur": exc.reason}


def est_battement(rule: dict) -> bool:   # gardé pour les appelants externes ; l'ingestion lit keryx/alerte_wazuh.py
    """Alerte de la règle Wazuh fournie (integrations/wazuh/keryx-battement.xml), reconnue à son groupe."""
    groups = rule.get("groups")
    return isinstance(groups, list) and GROUPE_BATTEMENT in groups


def message_battement(settings: Settings, tenant: Tenant, etat: str, minutes: int, source: str | None) -> dict:
    link = f"{settings.public_url}/"
    if etat == "manquant":
        subject = f"[Keryx] CHAÎNE MUETTE {tenant.key} : aucun heartbeat depuis {minutes} min"
        text = (f"[Keryx] CHAÎNE MUETTE : aucun heartbeat du client {tenant.key} depuis {minutes} min. La chaîne "
                f"Wazuh vers Keryx est peut-être coupée (manager, rule, intégration, réseau) : des alertes peuvent ne "
                f"plus arriver. {link}")
    else:
        subject = f"[Keryx] Chaîne rétablie {tenant.key} : heartbeat reçu après {minutes} min"
        text = f"[Keryx] Chaîne rétablie : heartbeat du client {tenant.key} reçu de nouveau après {minutes} min. {link}"
    data = {"type": f"keryx.battement_{etat}", "client": tenant.key, "minutes": minutes, "url": link}
    if source:
        data["source"] = source
    return {"subject": subject, "text": text, "data": data}


def message_rafale(settings: Settings, tenant: Tenant, ticket: Ticket, n: int, minutes: int) -> dict:
    """Un seul message pour une rafale (keryx/rafales.py) : client, règle, nombre, lien vers la file filtrée."""
    link = f"{settings.public_url}/tickets?" + urlencode({"client": tenant.key, "regle": ticket.rule_id})
    # L'identifiant vient de l'alerte : hors des caractères d'un identifiant de règle, il pourrait porter une mention ou
    # un lien dans le canal de discussion.
    regle = re.sub(r"[^A-Za-z0-9_.-]", "?", str(ticket.rule_id))[:64]
    subject = f"[Keryx] BURST {tenant.key} : {n} tickets de la rule {regle} en {minutes} min"
    text = (f"[Keryx] BURST : {n} nouveaux tickets de la rule {regle} chez le client {tenant.key} en {minutes} min. "
            f"L'on-call n'est plus appelé ticket par ticket pour cette rule, sauf criticality High ou Critical, "
            f"équipement sensible ou vital. {link}")
    return {"subject": subject, "text": text, "data": {"type": "keryx.rafale", "client": tenant.key, "regle": ticket.rule_id,
                                                       "tickets": n, "minutes": minutes, "url": link}}


def message_limitation(settings: Settings, tenant: Tenant, minutes: int, limite: int) -> dict:
    """Débit d'ingestion d'un client au-dessus de sa limite depuis plusieurs minutes (keryx/limites.py)."""
    link = f"{settings.public_url}/"
    subject = f"[Keryx] DÉBIT LIMITÉ {tenant.key} : alertes refusées depuis {minutes} min"
    if tenant.limitation_instance:
        cause = f"tous clients confondus, Keryx reçoit plus de {limite} alertes par minute, et {tenant.key} dépasse sa part"
        suite = "Chercher le client bruyant ou relever KERYX_INGEST_INSTANCE_LIMIT."
    else:
        cause = f"le client {tenant.key} envoie plus de {limite} alertes par minute"
        suite = "Chercher la rule bruyante ou relever la limite du client."
    text = (f"[Keryx] DÉBIT LIMITÉ depuis {minutes} min : {cause}. Une partie est refusée ; High, Critical et heartbeat "
            f"gardent une part réservée. {suite} {link}")
    return {"subject": subject, "text": text, "data": {"type": "keryx.limitation", "client": tenant.key, "minutes": minutes,
                                                       "limite": limite, "cause": "instance" if tenant.limitation_instance else "client",
                                                       "url": link}}


def message_a_attribuer(settings: Settings) -> dict:
    """Alertes graves d'un serveur partagé dont le client n'est pas reconnu (keryx/serveurs.py) : ni client ni machine."""
    link = f"{settings.public_url}/a-attribuer"
    text = (f"[Keryx] À ATTRIBUER : des alertes High ou Critical d'un serveur Wazuh partagé n'ont pas de client reconnu et aucun "
            f"ticket. Un manager doit les attribuer. {link}")
    return {"subject": "[Keryx] À ATTRIBUER : alertes High ou Critical sans client reconnu", "text": text,
            "data": {"type": "keryx.a_attribuer", "url": link}}


def queue_client(db: DbSession, tenant: Tenant, msg: dict, motif: str = "battement") -> Notification | None:
    """Message sans ticket vers le canal d'astreinte du client, s'il en a un (battement manquant ou rétabli, rafale)."""
    channel = _channel(db, tenant.astreinte_canal_id)
    if channel is None:
        return None
    n = Notification(tenant_id=tenant.id, ticket_id=None, channel=channel.kind[:16], recipient=channel.name[:200],
                     content=json.dumps(msg, ensure_ascii=False), status="en_attente", canal_id=channel.id,
                     motif=motif)
    db.add(n)
    db.flush()          # identifiant attribué tout de suite : l'appelant le transmet à l'envoi après validation
    return n


def receive_heartbeat(db: DbSession, settings: Settings, tenant: Tenant, source: str | None) -> list[Notification]:
    """Battement reçu : aucune création de ticket ; heure et source notées ; fin d'une absence signalée. `source` :
    le manager ou l'agent qui a émis l'alerte de battement (Wazuh 4.x), ou l'indexeur lu par Keryx (Wazuh 5, ADR-0047)."""
    now = utcnow()
    source = (source or "")[:200] or None
    precedent = tenant.battement_at or tenant.battement_depuis
    tenant.battement_at, tenant.battement_source = now, source
    out = []
    if tenant.battement_manquant_at is not None:
        tenant.battement_manquant_at = None
        minutes = int((now - as_utc(precedent)).total_seconds() // 60) if precedent else 0
        audit.record(db, "keryx", "battement.retabli", "tenant", tenant.key, tenant.id, {"source": source})
        if tenant.battement_active:
            n = queue_client(db, tenant, message_battement(settings, tenant, "retabli", minutes, source))
            if n is not None:
                out.append(n)
    return out


def check_heartbeats(db: DbSession, settings: Settings, now) -> tuple[list[Notification], int]:
    """Signale une fois chaque client dont aucun battement n'est arrivé depuis son délai d'alerte. Renvoie les messages
    à envoyer et le nombre de clients signalés (avec ou sans canal d'astreinte)."""
    out, signales = [], 0
    for tenant in db.scalars(select(Tenant).where(Tenant.battement_active.is_(True), Tenant.battement_manquant_at.is_(None))):
        ref = tenant.battement_at or tenant.battement_depuis
        delai = int(tenant.battement_delai_min or 15)
        if ref is None or as_utc(ref) + timedelta(minutes=delai) > now:
            continue
        seuil = now - timedelta(minutes=delai)
        if not db.execute(update(Tenant).where(Tenant.id == tenant.id, Tenant.battement_manquant_at.is_(None),
                                               or_(Tenant.battement_at.is_(None), Tenant.battement_at <= seuil))
                          .values(battement_manquant_at=now).execution_options(synchronize_session=False)).rowcount:
            continue          # un autre processus l'a signalé, ou un battement vient d'arriver
        minutes = int((now - as_utc(ref)).total_seconds() // 60)
        signales += 1
        audit.record(db, "keryx", "battement.manquant", "tenant", tenant.key, tenant.id,
                     {"dernier": rfc3339(tenant.battement_at), "minutes": minutes})
        n = queue_client(db, tenant, message_battement(settings, tenant, "manquant", minutes, tenant.battement_source))
        if n is not None:
            out.append(n)
    return out, signales


# ---------------------------------------------------------------- file d'envoi
def _channel(db: DbSession, channel_id: str | None) -> OnCallChannel | None:
    c = db.get(OnCallChannel, channel_id) if channel_id else None
    return c if c is not None and c.active else None


def _queue(db: DbSession, settings: Settings, motif: str, ticket: Ticket, tenant: Tenant, channel: OnCallChannel,
           actor: str, delai_min: int | None = None) -> Notification:
    msg = message(settings, motif, ticket, tenant, channel, delai_min)
    n = Notification(tenant_id=tenant.id, ticket_id=ticket.id, channel=channel.kind[:16], recipient=channel.name[:200],
                     content=json.dumps(msg, ensure_ascii=False), status="en_attente", canal_id=channel.id, motif=motif)
    db.add(n)
    db.add(TicketEvent(ticket_id=ticket.id, actor=actor, action=motif, visible_client=False,
                       details={"canal": channel.name, **({"delai_minutes": delai_min} if delai_min else {})}))
    audit.record(db, actor, f"astreinte.{motif}", "ticket", ticket.ref, tenant.id, {"canal": channel.name})
    return n


def queue_new_ticket(db: DbSession, settings: Settings, tenant: Tenant, ticket: Ticket, actor: str) -> list[Notification]:
    """À l'ouverture : prévient l'astreinte du client si la criticité est de celles que le manager a choisies."""
    if not tenant.astreinte_active or ticket.criticite_initiale not in (tenant.astreinte_criticites or []):
        return []
    channel = _channel(db, tenant.astreinte_canal_id)
    if channel is None:
        return []
    ticket.astreinte_at = utcnow()
    return [_queue(db, settings, "astreinte", ticket, tenant, channel, actor)]


def _envoyer(session_factory, settings: Settings, box: SecretBox, notification_id: str,
             depuis: str = boite_envoi.EN_ATTENTE, essais_vus: int | None = None) -> bool:
    """Envoie un message de la boîte d'envoi sur son canal (keryx/boite_envoi.py) : prise atomique, envoi sans
    transaction ouverte ni verrou du journal d'audit, puis résultat. Faux : une autre tâche l'a pris ou traité."""
    prise = boite_envoi.prendre(session_factory, notification_id, canal=True, depuis=depuis, essais_vus=essais_vus)
    if prise is None:
        return False
    db = portee.session_systeme(session_factory, "astreinte")
    try:
        channel = db.get(OnCallChannel, prise.canal_id)
        if channel is not None:
            db.expunge(channel)          # lu hors session pendant l'envoi
        db.rollback()
    finally:
        db.close()
    code = None
    if channel is None or not channel.active:
        statut, reason = "canal_inactif", "canal_inactif"
    else:
        barriere.attendre(session_factory, settings, "astreinte")
        try:
            code = deliver(settings, box, channel, json.loads(prise.content))
            statut, reason = "envoye", None
        except DeliveryError as exc:
            statut, code, reason = "echec", exc.http_status, exc.reason
        except Exception as exc:  # noqa: BLE001 - toute erreur d'envoi finit en « echec », jamais en suspens
            statut, code, reason = "echec", None, type(exc).__name__
    db = portee.session_systeme(session_factory, "astreinte")
    try:
        rendu = boite_envoi.rendre(db, prise, statut, http_status=code)
        audit.record(db, "keryx", "astreinte.envoi", "notification", prise.id, prise.tenant_id,
                     {"motif": prise.motif, "canal": prise.recipient, "statut": statut, "code": code,
                      **({"erreur": reason} if reason else {}),
                      **({} if rendu else {"reprise_par_une_autre_tache": True})})
        db.commit()
    finally:
        db.close()
    return True


def send_pending(session_factory, settings: Settings, notification_ids: list[str]) -> None:
    """Envoie les messages d'astreinte et d'escalade en attente ; chaque tentative est inscrite au registre. Appelé
    après la transaction qui a inscrit les lignes : aucun envoi sous transaction ni sous le verrou du journal."""
    if not notification_ids:
        return
    box = SecretBox(settings.secret_key)
    for i in notification_ids:
        _envoyer(session_factory, settings, box, i)


def tick(session_factory, settings: Settings, now=None) -> dict:
    """Tâche de fond : escalade des tickets prévenus et non acquittés au-delà du délai, relance des envois en échec,
    reprise des messages qu'un arrêt a laissés « en_attente » ou « en_cours » (keryx/boite_envoi.py)."""
    now = as_utc(now) if now else utcnow()
    escalated, relances, reprises = [], [], []
    db = portee.session_systeme(session_factory, "astreinte")
    try:
        rows = db.execute(select(Ticket, Tenant).join(Tenant, Tenant.id == Ticket.tenant_id).where(
            Ticket.status.in_(OPEN), Ticket.acquitted_at.is_(None), Ticket.astreinte_at.is_not(None),
            Ticket.escalade_at.is_(None), Tenant.astreinte_active.is_(True))).all()
        for t, tenant in rows:
            delai = int((tenant.astreinte_delais or DELAIS_DEFAUT).get(t.criticite_initiale)
                        or DELAIS_DEFAUT.get(t.criticite_initiale, 15))
            if as_utc(t.astreinte_at) + timedelta(minutes=delai) > now:
                continue
            channel = _channel(db, tenant.escalade_canal_id)
            if channel is None:
                continue
            # prise atomique : une seule escalade par ticket, même avec plusieurs processus
            if not db.execute(update(Ticket).where(Ticket.id == t.id, Ticket.escalade_at.is_(None))
                              .values(escalade_at=now)).rowcount:
                continue
            escalated.append(_queue(db, settings, "escalade", t, tenant, channel, "keryx", delai))
        silences, signales = check_heartbeats(db, settings, now)
        from . import limites, serveurs      # tous deux lisent ce module
        silences += limites.signaler(db, settings, now)
        db.flush()
        escalated = [n.id for n in escalated + silences]
        failed = db.scalars(select(Notification).where(Notification.canal_id.is_not(None), Notification.status == "echec",
                                                       Notification.attempts < MAX_ATTEMPTS)).all()
        relances = [n.id for n in failed if as_utc(n.ts) + timedelta(minutes=2 ** (n.attempts or 1)) <= now]
        reprises, abandons = boite_envoi.a_reprendre(db, settings, canal=True, max_essais=MAX_ATTEMPTS, now=now)
        for n in abandons:
            if boite_envoi.abandonner(db, n):
                audit.record(db, "keryx", "astreinte.envoi", "notification", n.id, n.tenant_id,
                             {"motif": n.motif, "canal": n.recipient, "statut": "echec", "code": None,
                              "erreur": boite_envoi.ERREUR_INTERROMPU, "essais": n.attempts})
        db.commit()
        # Après ce commit : l'annonce verrouille un serveur puis le journal d'audit, déjà tenu plus haut.
        partages = [n.id for n in serveurs.annoncer(db, settings, now)]
    finally:
        db.close()
    send_pending(session_factory, settings, escalated + partages)
    box = SecretBox(settings.secret_key)
    # Prise atomique de chaque ligne dans _envoyer : une seule tâche relance ou reprend chaque message.
    relances = [i for i in relances if _envoyer(session_factory, settings, box, i, "echec")]
    reprises = [i for i, depuis, essais in reprises if _envoyer(session_factory, settings, box, i, depuis, essais)]
    return {"escalades": len(escalated) - len(silences), "battements_manquants": signales, "relances": len(relances),
            "reprises": len(reprises)}
