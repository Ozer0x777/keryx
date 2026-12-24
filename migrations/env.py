"""Migrations Keryx (Alembic). URL de base : KERYX_DATABASE_URL_MIGRATIONS (rôle propriétaire du schéma, ADR-0045) si
elle est réglée, sinon KERYX_DATABASE_URL."""
from alembic import context
from sqlalchemy import event

from keryx import models  # noqa: F401  (enregistre les tables)
from keryx.config import Settings, url_migrations
from keryx.db import Base, annoncer_systeme, make_engine, verrou_migrations

config = context.config
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(url=url_migrations(Settings()), target_metadata=target_metadata,
                      literal_binds=True, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    settings = Settings()
    # Portée système : une migration de données voit toutes les lignes malgré la Row-Level Security, même menée par
    # un rôle propriétaire sans droit de superutilisateur (politiques forcées, migration 0044).
    engine = annoncer_systeme(make_engine(url_migrations(settings), settings=settings))
    sqlite = engine.dialect.name == "sqlite"
    if sqlite:
        # SQLite recrée une table pour certaines modifications (mode « batch » : copie, suppression, renommage).
        # Avec les clés étrangères actives, supprimer l'ancienne table supprimerait EN CASCADE les lignes des
        # tables filles (notifications, alertes brutes, commentaires…). On les désactive donc pendant la migration
        # (la commande ne peut pas changer dans une transaction : on la pose à la connexion) puis on contrôle.
        @event.listens_for(engine, "connect")
        def _fk_off(dbapi_conn, _record):  # pragma: no cover - configuration
            dbapi_conn.execute("PRAGMA foreign_keys=OFF")
    with engine.connect() as connection:
        # render_as_batch : modifications de colonnes compatibles SQLite
        context.configure(connection=connection, target_metadata=target_metadata, render_as_batch=True)
        with context.begin_transaction():
            # PostgreSQL : une migration à la fois (ADR-0048, constat A4). Le verrou est pris avant qu'Alembic lise le
            # niveau du schéma : un second lancement simultané attend ici, puis ne trouve rien à faire. Il couvre
            # aussi les droits accordés plus bas, et il est rendu à la fin de la transaction.
            verrou_migrations(connection, settings.migrations_attente_s)
            context.run_migrations()
            if sqlite:
                broken = connection.exec_driver_sql("PRAGMA foreign_key_check").fetchall()
                if broken:
                    raise RuntimeError(f"Migration annulée : {len(broken)} ligne(s) orpheline(s) après migration.")
            elif settings.database_url_migrations and settings.database_url.startswith("postgresql"):
                # Rôles séparés : les tables que la migration vient de créer reçoivent les droits du rôle applicatif,
                # dans la même transaction. Rôle pas encore créé : `keryx roles-base` le fera.
                from keryx import roles_pg
                role = roles_pg.nom_du_role(settings.database_url)
                if role != connection.engine.url.username and roles_pg.existe(connection, role):
                    roles_pg.accorder(connection, role)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
