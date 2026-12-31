"""Barrière de sortie (ADR-0048, section 16.1, décision 6 ; section 24).

Ce qui sort de Keryx ne se rappelle pas : un numéro de ticket notifié, une ligne d'audit remise au SIEM. Si le serveur
PostgreSQL primaire tombe juste après, et que le réplica ne l'avait pas reçu, la base promue ne connaît plus ce qui a
été annoncé. Avant un envoi, Keryx attend donc que le réplica synchrone ait tout reçu jusque-là, avec un délai borné.

La base est réglée en `synchronous_commit = local` : aucune écriture ordinaire n'attend le réplica. Ici seulement, une
transaction demande `on` et pose un message dans le journal de transactions (pg_logical_emit_message) : sa validation
attend le réplica, et tout ce qui la précède dans ce journal est alors sur le réplica aussi. Rien n'est écrit dans une
table. Sans réplica synchrone déclaré, la validation rend la main aussitôt : la barrière ne coûte rien.

L'attente se produit après l'exécution de COMMIT : `statement_timeout` ne la borne pas (essayé sur PostgreSQL 16 et 18).
C'est donc Keryx qui l'annule au bout du délai ; PostgreSQL garde la transaction et le signale par un avertissement.
[PDIS IV.2.3.g, IV.2.3.j ; IV.3.9]
"""
from __future__ import annotations

import logging
import threading
import time
import weakref

from sqlalchemy import text

from . import audit, portee

log = logging.getLogger("keryx.barriere")

PAUSE_S = 60.0          # réplica absent : on ne l'attend de nouveau qu'une fois par minute, pas à chaque envoi
PAUSE_ERREUR_S = 10.0    # barrière impossible (base injoignable, plus de connexion libre) : ne pas la retenter à chaque envoi
AVIS_ATTENTE_ANNULEE = "01000"      # avertissement de PostgreSQL, « canceling wait for synchronous replication »


class _Etat:
    """Ce que ce processus sait du réplica d'une base."""

    def __init__(self) -> None:
        self.verrou = threading.Lock()
        self.absent_depuis: float | None = None
        self.prochain_essai = 0.0
        self.sans_replica = 0           # envois faits sans la garantie depuis l'absence
        self.a_inscrire: tuple[str, dict] | None = None


_etats: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()
_etats_verrou = threading.Lock()


def _etat(engine) -> _Etat:
    with _etats_verrou:
        return _etats.setdefault(engine, _Etat())


def _attendre_replica(engine, delai_s: float) -> bool:
    """Vrai : le réplica synchrone a tout reçu, ou aucun n'est déclaré. Faux : délai dépassé."""
    avis: list[str] = []
    prete = engine.raw_connection()
    annulee = threading.Event()
    try:
        c = prete.driver_connection

        def noter(d) -> None:
            avis.append(d.sqlstate)

        def annuler() -> None:
            annulee.set()
            try:
                c.cancel_safe(timeout=5)
            except Exception as exc:  # noqa: BLE001 - la connexion est perdue : les délais TCP rendront la main
                log.warning("Barrière de sortie : attente non annulée (%s)", type(exc).__name__)

        c.add_notice_handler(noter)
        minuterie = threading.Timer(delai_s, annuler)
        minuterie.daemon = True
        try:
            with c.cursor() as cur:
                cur.execute("SET LOCAL synchronous_commit = on")
                cur.execute("SELECT pg_logical_emit_message(true, 'keryx', 'barriere')")
            minuterie.start()
            c.commit()
        finally:
            minuterie.cancel()
            if minuterie.ident is not None:
                minuterie.join()        # une annulation en route ne doit pas atteindre la requête suivante
            c.remove_notice_handler(noter)
    finally:
        if annulee.is_set():
            prete.invalidate()
        prete.close()
    return AVIS_ATTENTE_ANNULEE not in avis


def _inscrire(session_factory, etat: _Etat) -> None:
    """Un changement d'état au journal d'audit. Attente de verrou bornée : l'appelant peut tenir celui du journal ;
    l'inscription est alors refaite à l'envoi suivant."""
    if etat.a_inscrire is None:
        return
    action, details = etat.a_inscrire
    db = portee.session_systeme(session_factory, "état du réplica de la base")
    try:
        db.execute(text("SET LOCAL lock_timeout = '2s'"))
        db.execute(text("SET LOCAL synchronous_commit = local"))
        audit.record(db, "keryx", action, "base", None, None, details)
        db.commit()
        etat.a_inscrire = None
    except Exception as exc:  # noqa: BLE001 - ne jamais empêcher l'envoi
        db.rollback()
        log.warning("Barrière de sortie : « %s » non inscrit au journal d'audit (%s)", action, type(exc).__name__)
    finally:
        db.close()


def attendre(session_factory, settings, usage: str) -> bool:
    """À appeler juste avant un envoi vers l'extérieur. Ne lève jamais d'erreur et n'empêche jamais l'envoi : une alerte
    qui ne part pas est pire qu'une alerte envoyée sans réplica. Faux : envoi fait sans cette garantie."""
    delai = settings.barriere_s
    engine = session_factory.kw.get("bind")
    if delai <= 0 or engine is None or engine.dialect.name != "postgresql":
        return True
    etat = _etat(engine)
    # Attente bornée ici aussi : derrière un envoi qui attend une connexion libre, les suivants ne font pas la queue.
    if not etat.verrou.acquire(timeout=delai):
        log.warning("Barrière de sortie occupée : envoi « %s » fait sans elle.", usage)
        return False
    try:
        now = time.monotonic()
        if now < etat.prochain_essai:
            if etat.absent_depuis is not None:
                etat.sans_replica += 1
            return False
        try:
            recu = _attendre_replica(engine, delai)
        except Exception as exc:  # noqa: BLE001 - base injoignable, pilote : l'envoi suivra son propre chemin d'erreur
            log.warning("Barrière de sortie non passée avant « %s » (%s)", usage, type(exc).__name__)
            etat.prochain_essai = time.monotonic() + PAUSE_ERREUR_S
            return False
        if recu:
            if etat.absent_depuis is not None:
                duree = int(time.monotonic() - etat.absent_depuis)
                log.info("Réplica synchrone revenu après %s s ; %s envoi(s) faits sans lui.", duree, etat.sans_replica)
                etat.a_inscrire = ("replication.retablie", {"duree_s": duree, "envois_sans_replica": etat.sans_replica})
                etat.absent_depuis, etat.sans_replica = None, 0
        else:
            if etat.absent_depuis is None:
                etat.absent_depuis = now
                log.warning("Réplica synchrone sans réponse après %s s : les envois continuent sans lui.", delai)
                etat.a_inscrire = ("replication.absente", {"delai_s": delai, "usage": usage})
            etat.sans_replica += 1
            etat.prochain_essai = time.monotonic() + PAUSE_S
        _inscrire(session_factory, etat)
        return recu
    finally:
        etat.verrou.release()
