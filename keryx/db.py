"""Accès base de données (SQLAlchemy 2). SQLite en test, PostgreSQL en production."""
from __future__ import annotations

import sys
import time

from sqlalchemy import DateTime, create_engine, event, func, select, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .ids import utcnow


class Base(DeclarativeBase):
    pass


# Réglages des connexions à PostgreSQL : (champ de Settings, variable, minimum).
_REGLAGES_PG = (
    ("db_pool_size", "KERYX_DB_POOL_SIZE", 1), ("db_max_overflow", "KERYX_DB_MAX_OVERFLOW", 0),
    ("db_pool_timeout_s", "KERYX_DB_POOL_TIMEOUT_S", 1), ("db_connect_timeout_s", "KERYX_DB_CONNECT_TIMEOUT_S", 1),
    ("db_keepalives_idle_s", "KERYX_DB_KEEPALIVES_IDLE_S", 1),
    ("db_keepalives_interval_s", "KERYX_DB_KEEPALIVES_INTERVAL_S", 1),
    ("db_keepalives_count", "KERYX_DB_KEEPALIVES_COUNT", 1),
    ("db_tcp_user_timeout_ms", "KERYX_DB_TCP_USER_TIMEOUT_MS", 0),
    ("db_statement_timeout_ms", "KERYX_DB_STATEMENT_TIMEOUT_MS", 0),
)


def options_postgresql(url: str, settings=None, application: bool = False) -> dict:
    """Arguments de create_engine pour PostgreSQL (ADR-0048, constat A2) : contrôle de chaque connexion avant de la
    prêter (une connexion fermée par un redémarrage ou une bascule de la base est remplacée sans erreur), pool
    réglable, délai de connexion, keepalives TCP. Un paramètre de connexion écrit dans l'URL l'emporte sur le réglage
    de même nom. `application` : moteur de l'API ou du worker, seul à recevoir la durée maximale d'une requête.
    Valeur hors bornes : ValueError, qui nomme la variable."""
    if settings is None:
        from .config import Settings
        settings = Settings()
    for champ, variable, minimum in _REGLAGES_PG:
        if getattr(settings, champ) < minimum:
            raise ValueError(f"{variable} : valeur {getattr(settings, champ)} refusée, minimum {minimum}.")
    dans_l_url = make_url(url).query
    # Session en UTC, pour que les dates relues soient toujours en UTC (RFC 3339).
    options = ["-c timezone=UTC"]
    if application and settings.db_statement_timeout_ms:
        options.append(f"-c statement_timeout={settings.db_statement_timeout_ms}")
    if isinstance(dans_l_url.get("options"), str):
        options.append(dans_l_url["options"])        # écrites dans l'URL : gardées, et lues après celles-ci
    connexion = {"options": " ".join(options)}
    for nom, valeur in (("connect_timeout", settings.db_connect_timeout_s), ("keepalives", 1),
                        ("keepalives_idle", settings.db_keepalives_idle_s),
                        ("keepalives_interval", settings.db_keepalives_interval_s),
                        ("keepalives_count", settings.db_keepalives_count),
                        ("tcp_user_timeout", settings.db_tcp_user_timeout_ms)):
        if nom not in dans_l_url:
            connexion[nom] = valeur
    return {"connect_args": connexion, "pool_pre_ping": True, "pool_size": settings.db_pool_size,
            "max_overflow": settings.db_max_overflow, "pool_timeout": settings.db_pool_timeout_s}


def make_engine(url: str, immediate: bool = True, settings=None, application: bool = False) -> Engine:
    """Moteur de la base. PostgreSQL : voir options_postgresql ; les réglages viennent de `settings`, ou de
    l'environnement quand il n'est pas donné (commandes en ligne, migrations). SQLite : inchangé."""
    is_sqlite = url.startswith("sqlite")
    if is_sqlite:
        engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 15}, future=True)
    else:
        engine = create_engine(url, future=True, **options_postgresql(url, settings, application))
    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - configuration
            dbapi_conn.isolation_level = None  # SQLAlchemy gère BEGIN lui-même
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=15000")
            cur.close()

        @event.listens_for(engine, "begin")
        def _sqlite_begin(conn):  # pragma: no cover - configuration
            # BEGIN IMMEDIATE : une seule transaction d'écriture à la fois, ce qui évite les lectures
            # périmées (numérotation des tickets, chaîne d'audit). Lecture seule : BEGIN simple.
            conn.exec_driver_sql("BEGIN IMMEDIATE" if immediate else "BEGIN")
    return engine


def annoncer_systeme(engine: Engine) -> Engine:
    """PostgreSQL : toute transaction ouverte par ce moteur annonce la portée système à la base, pour les politiques
    de Row-Level Security (keryx/rls.py, ADR-0045). Réservé aux opérations qui travaillent sur la base entière sans
    passer par une session : migrations, copie de base. Réglage de transaction (SET LOCAL) : rien ne reste sur la
    connexion après la transaction. Sans effet sous SQLite."""
    if engine.dialect.name == "postgresql":
        @event.listens_for(engine, "begin")
        def _portee_systeme(conn):
            conn.exec_driver_sql("SELECT set_config('keryx.portee', 'systeme', true)")
    return engine


VERROU_MIGRATIONS = 0x6B72786D6967  # « krxmig » : verrou consultatif des migrations et de la préparation des rôles


class MigrationEnCours(RuntimeError):
    pass


def verrou_migrations(connexion, attente_s: int | None = None) -> None:
    """Une seule modification du schéma à la fois sur une base (ADR-0048, lot 4, constat A4). À appeler au début de
    la transaction qui migre ou qui prépare les rôles : verrou consultatif de transaction, rendu par PostgreSQL à la
    validation, à l'annulation ou à la perte de la connexion ; rien à libérer, et il passe à travers un répartiteur de
    connexions en mode transaction. Un second lancement (autre service, autre machine) attend ici la fin du premier,
    puis lit le niveau du schéma : il ne trouve alors plus rien à faire. Attente bornée (KERYX_MIGRATIONS_ATTENTE_S) :
    au-delà, MigrationEnCours. Sans effet sous SQLite, où une seule écriture passe à la fois."""
    if connexion.dialect.name != "postgresql":
        return
    if attente_s is None:
        from .config import Settings
        attente_s = Settings().migrations_attente_s
    fin, annonce = time.monotonic() + attente_s, False
    while not connexion.execute(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": VERROU_MIGRATIONS}).scalar():
        if time.monotonic() >= fin:
            raise MigrationEnCours(f"Une autre migration de cette base est en cours depuis plus de {attente_s} s "
                                   "(KERYX_MIGRATIONS_ATTENTE_S) : rien n'a été modifié, relancer quand elle a fini.")
        if not annonce:
            print(f"Une autre migration de cette base est en cours : attente de sa fin ({attente_s} s au plus).",
                  file=sys.stderr, flush=True)
            annonce = True
        time.sleep(0.5)


def make_session_factory(engine: Engine):
    """Fabrique de sessions, avec le filtre par client de l'ORM (keryx/portee.py, ADR-0044) : une session lit les
    tables à client seulement après avoir annoncé sa portée."""
    from . import portee
    fabrique = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    portee.installer(fabrique)
    return fabrique


def verrouiller_ligne(db: Session, modele, ident):
    """Relit une ligne en la verrouillant jusqu'à la fin de la transaction, pour une écriture qui dépend de son état
    (statut d'un ticket, par exemple). Renvoie l'objet relu, ou None s'il n'existe plus.

    PostgreSQL : SELECT … FOR NO KEY UPDATE. Deux écritures sur la même ligne passent l'une après l'autre, et la seconde
    relit l'état laissé par la première ; l'ajout de lignes liées par clé étrangère n'est pas bloqué. SQLite : simple
    relecture, les écritures sont déjà sérialisées (BEGIN IMMEDIATE).

    Ordre d'acquisition, le même partout pour éviter les interblocages : ligne du client (ingestion), ligne du ticket
    (plusieurs tickets : par identifiant croissant), verrou du journal d'audit, verrou de la file d'analyses. À appeler avant toute modification de l'objet dans la
    session : la relecture écrase les attributs en mémoire."""
    return db.scalars(select(modele).where(modele.id == ident).with_for_update(key_share=True)
                      .execution_options(populate_existing=True)).first()


def horloge(db: Session):
    """« Maintenant », à l'horloge commune des processus qui partagent la base (ADR-0048, constat A10) : celle de
    PostgreSQL, en expression SQL à employer dans la requête. SQLite : l'heure du processus, il n'y a qu'une machine."""
    if db.get_bind().dialect.name == "postgresql":
        return func.clock_timestamp(type_=DateTime(timezone=True))
    return utcnow()


def ecart_horloge_ms(db: Session) -> int | None:
    """Avance (positive) ou retard de ce processus sur la base, en millisecondes. SQLite : None."""
    if db.get_bind().dialect.name != "postgresql":
        return None
    avant = utcnow()
    base = db.scalar(select(horloge(db)))
    apres = utcnow()
    return round((avant + (apres - avant) / 2 - base).total_seconds() * 1000)


def verrou_essaye(db: Session, classe: int, cle: str) -> bool:
    """Verrou consultatif de transaction, sans attente : vrai s'il est obtenu, rendu à la fin de la transaction. Vaut
    entre toutes les instances. SQLite : toujours vrai, le verrou du processus suffit."""
    if db.get_bind().dialect.name != "postgresql":
        return True
    return bool(db.scalar(text("SELECT pg_try_advisory_xact_lock(:c, hashtext(:k))"), {"c": classe, "k": cle}))


def serialize_writes(db: Session, lock_id: int) -> None:
    """Verrou de transaction pour les sections qui doivent être sérialisées
    (chaîne d'audit). PostgreSQL : verrou consultatif ; SQLite : déjà sérialisé (BEGIN IMMEDIATE)."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": lock_id})
