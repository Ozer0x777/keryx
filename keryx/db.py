"""Accès base de données (SQLAlchemy 2). SQLite en test, PostgreSQL en production."""
from __future__ import annotations

from sqlalchemy import create_engine, event, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


def make_engine(url: str, immediate: bool = True) -> Engine:
    is_sqlite = url.startswith("sqlite")
    engine = create_engine(
        url,
        # PostgreSQL : session en UTC, pour que les dates relues soient toujours en UTC (RFC 3339).
        connect_args={"check_same_thread": False, "timeout": 15} if is_sqlite else {"options": "-c timezone=UTC"},
        future=True,
    )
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


def serialize_writes(db: Session, lock_id: int) -> None:
    """Verrou de transaction pour les sections qui doivent être sérialisées
    (chaîne d'audit). PostgreSQL : verrou consultatif ; SQLite : déjà sérialisé (BEGIN IMMEDIATE)."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": lock_id})
