"""Rôles PostgreSQL séparés (ADR-0045) : un rôle propriétaire du schéma, qui applique les migrations, et un rôle
applicatif qui sert l'API, le worker et les commandes en ligne.

Le rôle applicatif lit et écrit les lignes, rien d'autre : il ne possède aucune table, ne peut ni créer, ni modifier,
ni supprimer une table, ni activer ou désactiver la Row-Level Security, et n'a pas l'attribut BYPASSRLS. Les
politiques de keryx/rls.py s'appliquent donc à lui sans qu'il puisse s'y soustraire.

`preparer` crée ou met à jour le rôle applicatif (kit Docker, à chaque démarrage) ; `accorder` lui donne ses droits
sur les tables existantes et à venir (appelée aussi après chaque migration, migrations/env.py) ; `controler` relève
ce qui affaiblirait la séparation. PostgreSQL seulement. [PRIS IV.3.d ; PDIS IV.3.8.g]
"""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError

from . import rls
from .db import MigrationEnCours, make_engine, verrou_migrations

ALEMBIC = "alembic_version"


class RolesError(Exception):
    pass


def _q(nom: str) -> str:
    """Identifiant SQL entre guillemets."""
    return '"' + nom.replace('"', '""') + '"'


def nom_du_role(url: str) -> str:
    nom = make_url(url).username
    if not nom:
        raise RolesError("L'URL de la base ne nomme aucun rôle.")
    return nom


def existe(connexion, role: str) -> bool:
    return connexion.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).first() is not None


def _empreinte(connexion, role: str, mot_de_passe: str) -> str:
    """Empreinte SCRAM-SHA-256 du mot de passe, calculée par le client : le mot de passe ne figure ni dans
    l'instruction envoyée ni, donc, dans les journaux du serveur."""
    brute = connexion.connection.driver_connection
    return brute.pgconn.encrypt_password(mot_de_passe.encode(), role.encode(), b"scram-sha-256").decode()


def accorder(connexion, role: str) -> None:
    """Droits du rôle applicatif : lecture et écriture des lignes de toutes les tables du schéma public, présentes et
    à venir (créées ensuite par le rôle courant), usage des séquences ; lecture seule du niveau de migration. Aucun
    droit sur le schéma : la création d'objets dans `public` est retirée à tous (elle l'est d'office depuis
    PostgreSQL 15). À lancer par le rôle propriétaire des tables. Rejouable."""
    r = _q(role)
    base = _q(connexion.execute(text("SELECT current_database()")).scalar())
    instructions = [
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        f"REVOKE ALL ON SCHEMA public FROM {r}",
        f"GRANT USAGE ON SCHEMA public TO {r}",
        f"REVOKE TEMPORARY ON DATABASE {base} FROM PUBLIC",
        f"GRANT CONNECT ON DATABASE {base} TO {r}",
        f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {r}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {r}",
        f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {r}",
        f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {r}",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {r}",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {r}",
    ]
    for instruction in instructions:
        connexion.execute(text(instruction))
    for table, operations in rls.JOURNAUX.items():
        # Journaux d'audit en ajout seul (complément du 23/12/2026 de l'ADR-0045) : le rôle applicatif y ajoute des
        # lignes et les lit, il ne les modifie pas ; seule la copie du journal d'un portail garde la suppression.
        if _existe_table(connexion, table):
            connexion.execute(text(f"REVOKE {', '.join(operations)} ON {table} FROM {r}"))
    if _existe_table(connexion, ALEMBIC):
        # Le niveau de migration se lit (contrôle au démarrage, copie de base) ; seul le propriétaire l'écrit.
        connexion.execute(text(f"REVOKE INSERT, UPDATE, DELETE ON {ALEMBIC} FROM {r}"))


def _existe_table(connexion, table: str) -> bool:
    return connexion.execute(text("SELECT to_regclass('public.' || :t)"), {"t": table}).scalar() is not None


def controler(connexion, role: str) -> list[str]:
    """Ce qui, pour ce rôle, viderait la séparation de son sens. Liste vide : rien à signaler."""
    ligne = connexion.execute(text(
        "SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = :r"), {"r": role}).first()
    if ligne is None:
        return [f"le rôle {role} n'existe pas"]
    defauts = [f"le rôle {role} a l'attribut {nom}" for nom, vrai in
               zip(("SUPERUSER", "BYPASSRLS", "CREATEDB", "CREATEROLE"), ligne, strict=True) if vrai]
    possedees = connexion.execute(text(
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'S', 'v', 'm') AND pg_get_userbyid(c.relowner) = :r"),
        {"r": role}).scalar()
    if possedees:
        defauts.append(f"le rôle {role} possède {possedees} objet(s) du schéma public")
    if connexion.execute(text("SELECT has_schema_privilege(:r, 'public', 'CREATE')"), {"r": role}).scalar():
        defauts.append(f"le rôle {role} peut créer des objets dans le schéma public")
    membre = connexion.execute(text(
        "SELECT string_agg(p.rolname, ', ') FROM pg_auth_members m JOIN pg_roles p ON p.oid = m.roleid "
        "JOIN pg_roles e ON e.oid = m.member WHERE e.rolname = :r"), {"r": role}).scalar()
    if membre:
        defauts.append(f"le rôle {role} est membre de : {membre}")
    for table, operations in sorted(rls.JOURNAUX.items()):
        if _existe_table(connexion, table):
            gardes = [o for o in operations if connexion.execute(
                text("SELECT has_table_privilege(:r, :t, :o)"), {"r": role, "t": table, "o": o}).scalar()]
            if gardes:
                defauts.append(f"le rôle {role} garde le droit {', '.join(gardes)} sur le journal {table}")
    return defauts


def preparer(url_proprietaire: str, url_application: str) -> dict:
    """Crée le rôle applicatif nommé par `url_application` s'il manque, règle son mot de passe et ses attributs, lui
    accorde ses droits, puis contrôle le résultat. Se connecte avec `url_proprietaire`, qui doit pouvoir créer un
    rôle (superutilisateur ou CREATEROLE) quand le rôle manque. Rejouable : relancer après un changement de mot de
    passe dans la configuration l'applique. Rend {"role", "cree", "defauts"}."""
    if not (url_proprietaire.startswith("postgresql") and url_application.startswith("postgresql")):
        raise RolesError("Rôles séparés : PostgreSQL seulement.")
    proprietaire, role = nom_du_role(url_proprietaire), nom_du_role(url_application)
    if proprietaire == role:
        raise RolesError("KERYX_DATABASE_URL et KERYX_DATABASE_URL_MIGRATIONS nomment le même rôle : le rôle "
                         "applicatif doit être distinct du rôle propriétaire du schéma.")
    mot_de_passe = make_url(url_application).password
    engine = make_engine(url_proprietaire)
    try:
        with engine.begin() as c:
            # Deux préparations simultanées (deux machines, ADR-0048 constat A4) : l'une après l'autre.
            verrou_migrations(c)
            cree = not existe(c, role)
            if cree:
                attributs = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
            else:
                # Seuls les attributs à retirer sont nommés : PostgreSQL refuse à un rôle sans droit de
                # superutilisateur de nommer SUPERUSER, REPLICATION ou BYPASSRLS, même pour les confirmer absents.
                actuels = c.execute(text("SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls "
                                         "FROM pg_roles WHERE rolname = :r"), {"r": role}).one()
                attributs = " ".join(["LOGIN", *(f"NO{nom}" for nom, vrai in zip(
                    ("SUPERUSER", "CREATEDB", "CREATEROLE", "REPLICATION", "BYPASSRLS"), actuels, strict=True) if vrai)])
            if mot_de_passe:
                attributs += " PASSWORD '" + _empreinte(c, role, mot_de_passe).replace("'", "''") + "'"
            # Envoyée telle quelle : l'empreinte contient des « : », que text() prendrait pour des paramètres.
            c.exec_driver_sql(f"{'CREATE' if cree else 'ALTER'} ROLE {_q(role)} {attributs}")
            accorder(c, role)
            defauts = controler(c, role)
    except MigrationEnCours as exc:
        raise RolesError(str(exc)) from None
    except SQLAlchemyError as exc:
        raise RolesError(f"Préparation du rôle {role} impossible ({type(exc).__name__}) : le rôle de "
                         "KERYX_DATABASE_URL_MIGRATIONS doit posséder les tables et pouvoir créer un rôle "
                         "(superutilisateur ou CREATEROLE), ou le rôle doit être créé à la main "
                         "(docs/exploitation.md, « Rôles PostgreSQL »).") from None
    finally:
        engine.dispose()
    return {"role": role, "cree": cree, "defauts": defauts}


def etat(url_proprietaire: str, url_application: str) -> list[str]:
    """Contrôle seul, sans rien modifier."""
    role = nom_du_role(url_application)
    engine = make_engine(url_proprietaire)
    try:
        with engine.connect() as c:
            return controler(c, role)
    except SQLAlchemyError as exc:
        raise RolesError(f"Base injoignable ({type(exc).__name__}).") from None
    finally:
        engine.dispose()


def contournement(connexion) -> list[str]:
    """Attributs du rôle courant qui le soustraient à la Row-Level Security (SUPERUSER, BYPASSRLS) : les politiques,
    même forcées, ne s'appliquent pas à lui. Liste vide : rien à signaler, ou base autre que PostgreSQL."""
    if connexion.dialect.name != "postgresql":
        return []
    ligne = connexion.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")).first()
    return [nom for nom, vrai in zip(("SUPERUSER", "BYPASSRLS"), ligne or (), strict=False) if vrai]


def message_contournement(attributs: list[str]) -> str:
    return ("le rôle PostgreSQL de KERYX_DATABASE_URL a l'attribut " + " et ".join(attributs) + " : la Row-Level "
            "Security ne s'applique pas à lui, le cloisonnement par client ne repose plus que sur l'application. "
            "Utiliser un rôle sans ces attributs (docs/exploitation.md, « Rôles PostgreSQL »)")
