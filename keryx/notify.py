"""Notifications e-mail : uniquement la référence du ticket et un lien.

[PDIS IV.2.3.g] aucune information sur l'incident dans la notification ;
[PDIS IV.2.3.h, j] chaque notification est enregistrée (date, canal, destinataire, contenu, statut) ;
[RFC 8314 / RFC 3207] SMTP chiffré (TLS implicite ou STARTTLS), certificat vérifié.
"""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from sqlalchemy import select, update
from sqlalchemy.orm import Session as DbSession

from . import audit, barriere, boite_envoi, portee
from .config import Settings, mode_taches
from .ids import as_utc, utcnow
from .models import Notification, Tenant, Ticket

CRITICITES = ("Faible", "Moyenne", "Élevée", "Critique")     # du moins au plus grave
ECHECS_NOMINAL = ("echec", "non_envoye_smtp_absent", "sans_destinataire")


def message_for(settings: Settings, ticket: Ticket, base: str | None = None) -> tuple[str, str]:
    """`base` : adresse du portail du client quand il a un portail séparé (ADR-0037), sinon celle de l'instance."""
    subject = f"[Keryx] Nouveau ticket {ticket.ref}"
    body = (
        f"Un ticket a été ouvert : {ticket.ref}\n"
        f"Consultation (authentification requise) : {base or settings.public_url}/tickets/{ticket.ref}\n"
    )
    return subject, body


def portail_du_client(db: DbSession, settings: Settings, tenant: Tenant):
    """Console : portail séparé actif du client (ADR-0037), ou None."""
    if settings.mode != "console":
        return None
    from .models import Portail
    return db.scalars(select(Portail).where(Portail.tenant_id == tenant.id, Portail.actif.is_(True))).first()


def queue_new_ticket(db: DbSession, settings: Settings, tenant: Tenant, ticket: Ticket) -> list[Notification]:
    """Enregistre une notification « en_attente » par contact du client. La transaction métier n'envoie rien : l'envoi
    suit sa validation (send_pending), et la tâche de relance reprend la ligne si le processus s'arrête avant.
    Client avec un portail séparé : la notification attend l'accusé de réception du portail (« attente_portail »,
    deux minutes au plus, ADR-0027 décision 1) et renvoie vers son portail."""
    portail = portail_du_client(db, settings, tenant)
    subject, body = message_for(settings, ticket, portail.adresse if portail else None)
    recipients = [e for e in (tenant.contact_emails or []) if isinstance(e, str) and "@" in e]
    # Personnes à notifier selon la gravité (PDIS IV.2.3.d) : un contact peut ne recevoir qu'à partir d'une criticité.
    seuils = tenant.contacts_criticite or {}
    rang = CRITICITES.index(ticket.criticite_initiale) if ticket.criticite_initiale in CRITICITES else len(CRITICITES)
    recipients = [e for e in recipients if seuils.get(e) not in CRITICITES or CRITICITES.index(seuils[e]) <= rang]
    out = []
    if not recipients:
        n = Notification(tenant_id=tenant.id, ticket_id=ticket.id, channel="email", recipient="(aucun contact)",
                         content=f"{subject}\n{body}", status="sans_destinataire")
        db.add(n)
        out.append(n)
    for r in recipients:
        n = Notification(tenant_id=tenant.id, ticket_id=ticket.id, channel="email", recipient=r,
                         content=f"{subject}\n{body}", status="attente_portail" if portail else "en_attente",
                         portail="attente" if portail else None)
        db.add(n)
        out.append(n)
    return out


def _send(settings: Settings, recipient: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["From"] = settings.smtp_from
    msg["To"] = recipient
    msg["Subject"] = subject
    msg.set_content(body)
    ctx = ssl.create_default_context()
    if settings.smtp_tls == "ssl":
        server = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=settings.smtp_timeout_s, context=ctx)
    else:
        server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=settings.smtp_timeout_s)
        server.starttls(context=ctx)
    try:
        if settings.smtp_user:
            server.login(settings.smtp_user, settings.smtp_password or "")
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except smtplib.SMTPException:
            pass


def _envoyer(session_factory, settings: Settings, notification_id: str, depuis: str = boite_envoi.EN_ATTENTE,
             essais_vus: int | None = None) -> bool:
    """Envoie un courriel de la boîte d'envoi (keryx/boite_envoi.py) : prise atomique, envoi sans transaction ouverte
    ni verrou du journal d'audit, puis résultat. Faux : une autre tâche l'a pris ou traité."""
    if not settings.smtp_host:
        db = portee.session_systeme(session_factory, "notifications par mail")
        try:
            cond = [Notification.id == notification_id, Notification.status == depuis, Notification.canal_id.is_(None)]
            if essais_vus is not None:
                cond.append(Notification.attempts == essais_vus)
            fait = db.execute(update(Notification).where(*cond)
                              .values(status="non_envoye_smtp_absent", ts=utcnow(), pris_at=None)
                              .execution_options(synchronize_session=False)).rowcount
            if fait:
                n = boite_envoi.signaler(db, notification_id)
                audit.record(db, "keryx", "notification.send", "notification", n.id, n.tenant_id,
                             {"status": "non_envoye_smtp_absent", "recipient": n.recipient})
            db.commit()
        finally:
            db.close()
        return bool(fait)
    prise = boite_envoi.prendre(session_factory, notification_id, canal=False, depuis=depuis, essais_vus=essais_vus)
    if prise is None:
        return False
    subject, _, body = prise.content.partition("\n")
    barriere.attendre(session_factory, settings, "notification")
    try:
        _send(settings, prise.recipient, subject, body)
        statut, erreur = "envoye", None
    except Exception as exc:  # noqa: BLE001 - toute erreur d'envoi doit finir en « echec », jamais en suspens
        statut, erreur = "echec", type(exc).__name__
    db = portee.session_systeme(session_factory, "notifications par mail")
    try:
        if boite_envoi.rendre(db, prise, statut):
            if erreur:
                audit.record(db, "keryx", "notification.failed", "notification", prise.id, prise.tenant_id,
                             {"error": erreur})
            audit.record(db, "keryx", "notification.send", "notification", prise.id, prise.tenant_id,
                         {"status": statut, "recipient": prise.recipient})
        else:
            # L'envoi a duré plus que le délai de reprise : une autre tâche a repris la ligne et en inscrira le
            # résultat. Cette tentative reste au journal.
            audit.record(db, "keryx", "notification.send", "notification", prise.id, prise.tenant_id,
                         {"status": statut, "recipient": prise.recipient, "reprise_par_une_autre_tache": True})
        db.commit()
    finally:
        db.close()
    return True


def _secours(session_factory, settings: Settings, notification_ids: list[str]) -> None:
    """Moyen secondaire pour les courriels de la liste qui n'ont pas pu partir (PDIS IV.2.3.b)."""
    db = portee.session_systeme(session_factory, "notifications par mail")
    try:
        echecs = db.scalars(select(Notification).where(Notification.id.in_(notification_ids), Notification.canal_id.is_(None),
                                                       Notification.status.in_(ECHECS_NOMINAL))).all()
        secours = [s.id for n in echecs for s in [queue_secours(db, settings, n)] if s]
        db.commit()
    finally:
        db.close()
    if secours:
        from .astreinte import send_pending as send_oncall
        send_oncall(session_factory, settings, secours)


def send_pending(session_factory, settings: Settings, notification_ids: list[str]) -> None:
    """Envoie les notifications en attente et met à jour le registre. Appelé après la transaction métier, qui n'a fait
    qu'inscrire les lignes « en_attente » : aucun envoi sous transaction ni sous le verrou du journal d'audit."""
    if not notification_ids:
        return
    from .astreinte import send_pending as send_oncall
    send_oncall(session_factory, settings, notification_ids)     # astreinte de l'équipe d'abord (ADR-0032)
    for i in notification_ids:
        _envoyer(session_factory, settings, i)
    _secours(session_factory, settings, notification_ids)


def immediat(settings: Settings, notification_ids: list[str]) -> list[str]:
    """Notifications que le processus de l'API envoie lui-même après la réponse. Mode worker (ADR-0043) : aucune,
    le worker relève la boîte d'envoi (envoyer_en_attente) et l'API n'ouvre pas de connexion vers le relais."""
    return [] if mode_taches(settings) == "worker" else list(notification_ids)


LOT_ENVOI = 200
SECOURS_RECENT_H = 24


def envoyer_en_attente(session_factory, settings: Settings, arret=None) -> int:
    """Tâche du worker : envoie ce que les transactions métier ont inscrit « en_attente » (courriels du client,
    astreinte de l'équipe), les plus anciennes d'abord, et déclenche le moyen secondaire des tickets dont la
    notification n'a aucun destinataire (PDIS IV.2.3.b). Même chemin que l'envoi après une requête : prise atomique
    de chaque ligne (keryx/boite_envoi.py). Renvoie le nombre de lignes traitées."""
    from datetime import timedelta

    from sqlalchemy import exists
    from sqlalchemy.orm import aliased
    db = portee.session_systeme(session_factory, "relève de la boîte d'envoi des notifications")
    try:
        ids = list(db.scalars(select(Notification.id).where(Notification.status == boite_envoi.EN_ATTENTE)
                              .order_by(Notification.ts, Notification.id).limit(LOT_ENVOI)).all())
        secours = aliased(Notification)
        sans = list(db.scalars(
            select(Notification.id).join(Tenant, Tenant.id == Notification.tenant_id)
            .where(Notification.status == "sans_destinataire", Notification.canal_id.is_(None),
                   Notification.ticket_id.is_not(None), Tenant.notif_secours_canal_id.is_not(None),
                   Notification.ts >= utcnow() - timedelta(hours=SECOURS_RECENT_H),
                   ~exists().where(secours.ticket_id == Notification.ticket_id, secours.motif == "secours"))
            .limit(LOT_ENVOI)).all())
        db.rollback()
    finally:
        db.close()
    if arret is not None and arret.is_set():
        return 0
    send_pending(session_factory, settings, ids + sans)
    return len(ids) + len(sans)


def queue_secours(db: DbSession, settings: Settings, n: Notification) -> Notification | None:
    """Moyen secondaire (PDIS IV.2.3.b) : le courriel d'un ticket a échoué ; le canal secondaire du client reçoit le
    même contenu (numéro du ticket et lien), une seule fois par ticket."""
    from .astreinte import _channel
    if n.ticket_id is None:
        return None
    tenant = db.get(Tenant, n.tenant_id)
    canal = _channel(db, tenant.notif_secours_canal_id) if tenant else None
    if canal is None or db.scalars(select(Notification).where(Notification.ticket_id == n.ticket_id,
                                                               Notification.motif == "secours")).first():
        return None
    ticket = db.get(Ticket, n.ticket_id)
    subject, body = message_for(settings, ticket)
    msg = {"subject": subject, "text": f"{subject}\n{body}",
           "data": {"type": "keryx.notification", "ticket": ticket.ref, "url": f"{settings.public_url}/tickets/{ticket.ref}"}}
    import json
    s = Notification(tenant_id=tenant.id, ticket_id=ticket.id, channel=canal.kind[:16], recipient=canal.name[:200],
                     content=json.dumps(msg, ensure_ascii=False), status="en_attente", canal_id=canal.id, motif="secours")
    db.add(s)
    db.flush()
    audit.record(db, "keryx", "notification.secours", "ticket", ticket.ref, tenant.id,
                 {"canal": canal.name, "echec_nominal": n.status})
    return s


def retry_failed(session_factory, settings: Settings, now=None) -> int:
    """Tâche de relance et de reprise des courriels. Relance ceux en échec, avec un délai croissant (2^essais minutes)
    et un nombre d'essais borné. Reprend ceux qu'un arrêt a laissés « en_attente » ou « en_cours » (délais de
    keryx/boite_envoi.py) ; une ligne déjà prise le nombre maximal de fois passe en « echec ». Chaque tentative reste
    inscrite au registre des notifications [PDIS IV.2.3.h, j]. Renvoie le nombre de courriels relancés ou repris."""
    from datetime import timedelta
    now = now or utcnow()
    db = portee.session_systeme(session_factory, "notifications par mail")
    try:
        relances = []
        if settings.smtp_host:
            rows = db.scalars(select(Notification).where(Notification.status == "echec", Notification.canal_id.is_(None),
                                                         Notification.attempts < settings.notify_max_attempts)).all()
            relances = [(n.id, "echec", None) for n in rows
                        if as_utc(n.ts) + timedelta(minutes=2 ** (n.attempts or 1)) <= now]
        reprises, abandons = boite_envoi.a_reprendre(db, settings, canal=False, max_essais=settings.notify_max_attempts,
                                                     now=now)
        abandonnes = []
        for n in abandons:
            if boite_envoi.abandonner(db, n):
                abandonnes.append(n.id)
                audit.record(db, "keryx", "notification.failed", "notification", n.id, n.tenant_id,
                             {"error": boite_envoi.ERREUR_INTERROMPU, "essais": n.attempts})
                audit.record(db, "keryx", "notification.send", "notification", n.id, n.tenant_id,
                             {"status": "echec", "recipient": n.recipient})
        db.commit()
    finally:
        db.close()
    # Prise atomique de chaque ligne dans _envoyer : une seule tâche relance ou reprend chaque courriel.
    faits = [i for i, depuis, essais in relances + reprises if _envoyer(session_factory, settings, i, depuis, essais)]
    if faits or abandonnes:
        _secours(session_factory, settings, faits + abandonnes)
    return len(faits)
