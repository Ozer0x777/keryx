"""Boîte d'envoi des notifications (ADR-0041, version 0.17.0).

La transaction métier inscrit la notification au registre (« en_attente ») et n'envoie rien. L'envoi se fait après
elle, en trois transactions courtes, sans connexion réseau ouverte pendant qu'une transaction ou le verrou du journal
d'audit est tenu : un relais lent ne bloque plus les écritures.

1. Prise : mise à jour conditionnelle « en_attente » vers « en_cours », avec la date de prise et le nombre de prises.
   Une seule tâche l'obtient (la seconde ne modifie aucune ligne), sous SQLite comme sous PostgreSQL.
2. Envoi, hors de toute transaction.
3. Résultat : « envoye » ou « echec », inscrit avec son entrée au journal d'audit, seulement si la ligne est encore
   la prise de cette tâche.

Reprise : une ligne restée « en_attente » ou « en_cours » au-delà des délais (arrêt du processus avant ou pendant
l'envoi) est reprise par la tâche de relance, dans la limite du nombre maximal de prises ; au-delà elle passe en
« echec ». L'envoi est donc garanti au moins une fois : un arrêt entre l'envoi et l'inscription du résultat peut
produire un second message, jamais une notification perdue.

[PDIS IV.2.3.a, b, h, j ; OWASP ASVS 5.0.0 15.4.2, 15.4.3, 16.5.2]
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session as DbSession
from sqlalchemy.orm.attributes import flag_modified

from . import portee
from .config import Settings
from .ids import as_utc, utcnow
from .models import Notification

EN_ATTENTE, EN_COURS = "en_attente", "en_cours"
ERREUR_INTERROMPU = "interrompu"
# « État du système » : une ligne qui attend depuis plus longtemps n'a été ni envoyée ni reprise.
SOUFFRANCE = timedelta(minutes=10)


@dataclass(frozen=True)
class Prise:
    """Notification prise par une tâche d'envoi : ce qu'il faut pour envoyer sans session ouverte. `essai` est le
    nombre de prises après celle-ci ; il identifie la prise au moment d'inscrire le résultat."""
    id: str
    tenant_id: str
    ticket_id: str | None
    recipient: str
    content: str
    canal_id: str | None
    motif: str | None
    essai: int


def _canal(canal: bool):
    return Notification.canal_id.is_not(None) if canal else Notification.canal_id.is_(None)


def signaler(db: DbSession, notification_id: str) -> Notification:
    """Après une mise à jour conditionnelle (faite hors de l'ORM) : relit la ligne et la marque modifiée, pour que la
    console renvoie le registre au portail du client comme après toute autre écriture (keryx/synchro.py, surveiller)."""
    n = db.get(Notification, notification_id, populate_existing=True)
    flag_modified(n, "status")
    return n


def prendre(session_factory, notification_id: str, canal: bool, depuis: str = EN_ATTENTE,
            essais_vus: int | None = None) -> Prise | None:
    """Prise atomique d'une notification, validée avant tout envoi. `depuis` : état attendu (« en_attente », « echec »
    pour une relance, « en_cours » pour la reprise d'une prise abandonnée, alors avec `essais_vus`, le nombre de
    prises lu, pour ne pas reprendre une ligne qu'une autre tâche vient elle-même de reprendre). None : une autre
    tâche l'a prise ou traitée."""
    db = portee.session_systeme(session_factory, "boîte d'envoi des notifications")
    try:
        cond = [Notification.id == notification_id, Notification.status == depuis, _canal(canal)]
        if essais_vus is not None:
            cond.append(Notification.attempts == essais_vus)
        pris = db.execute(update(Notification).where(*cond)
                          .values(status=EN_COURS, pris_at=utcnow(), attempts=Notification.attempts + 1)
                          .execution_options(synchronize_session=False)).rowcount
        if not pris:
            db.rollback()
            return None
        n = signaler(db, notification_id)
        prise = Prise(n.id, n.tenant_id, n.ticket_id, n.recipient, n.content, n.canal_id, n.motif, n.attempts)
        db.commit()
        return prise
    finally:
        db.close()


def rendre(db: DbSession, prise: Prise, statut: str, **valeurs) -> bool:
    """Inscrit le résultat d'un envoi, dans la transaction de l'appelant (qui y ajoute l'entrée du journal d'audit).
    Faux : la ligne n'est plus cette prise (reprise entre-temps par une autre tâche), elle n'est pas modifiée."""
    rendu = bool(db.execute(update(Notification)
                            .where(Notification.id == prise.id, Notification.status == EN_COURS,
                                   Notification.attempts == prise.essai)
                            .values(status=statut, ts=utcnow(), pris_at=None, **valeurs)
                            .execution_options(synchronize_session=False)).rowcount)
    if rendu:
        signaler(db, prise.id)
    return rendu


def a_reprendre(db: DbSession, settings: Settings, canal: bool, max_essais: int,
                now: datetime) -> tuple[list[tuple[str, str, int]], list[Notification]]:
    """Lignes laissées en route par un arrêt : « en_attente » depuis plus de `notify_reprise_attente_s` (jamais
    prises) et « en_cours » depuis plus de `notify_reprise_en_cours_s` (prises, sans résultat). Renvoie les lignes à
    reprendre (identifiant, état, nombre de prises lu) et celles à abandonner : déjà prises `max_essais` fois."""
    limite_attente = now - timedelta(seconds=settings.notify_reprise_attente_s)
    limite_cours = now - timedelta(seconds=settings.notify_reprise_en_cours_s)
    reprises, abandons = [], []
    rows = db.scalars(select(Notification).where(Notification.status.in_((EN_ATTENTE, EN_COURS)), _canal(canal))
                      .order_by(Notification.ts, Notification.id)).all()
    for n in rows:
        if n.status == EN_ATTENTE:
            if as_utc(n.ts) <= limite_attente:
                reprises.append((n.id, EN_ATTENTE, n.attempts or 0))
        elif n.pris_at is None or as_utc(n.pris_at) <= limite_cours:
            if (n.attempts or 0) >= max_essais:
                abandons.append(n)
            else:
                reprises.append((n.id, EN_COURS, n.attempts or 0))
    return reprises, abandons


def abandonner(db: DbSession, n: Notification) -> bool:
    """Prise abandonnée une fois de trop : la ligne passe en « echec », sans nouvel envoi. Dans la transaction de
    l'appelant, qui l'inscrit au journal d'audit."""
    fait = bool(db.execute(update(Notification)
                           .where(Notification.id == n.id, Notification.status == EN_COURS,
                                  Notification.attempts == n.attempts)
                           .values(status="echec", ts=utcnow(), pris_at=None)
                           .execution_options(synchronize_session=False)).rowcount)
    if fait:
        signaler(db, n.id)
    return fait


def en_souffrance(db: DbSession, now: datetime | None = None) -> int:
    """Nombre de notifications ni envoyées ni reprises depuis plus de dix minutes : « en_attente », « en_cours », ou
    retenues pour un portail qui n'en accuse pas réception. Zéro en marche normale ; autre chose signale une tâche de
    relance ou une synchronisation arrêtée."""
    limite = (now or utcnow()) - SOUFFRANCE
    return db.scalar(select(func.count()).select_from(Notification).where(
        Notification.status.in_((EN_ATTENTE, EN_COURS, "attente_portail")),
        func.coalesce(Notification.pris_at, Notification.ts) <= limite)) or 0
