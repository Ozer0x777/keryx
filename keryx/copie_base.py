"""Copie d'une base Keryx vers une base PostgreSQL vide, au même niveau de migration (ADR-0038).

Sert au passage d'un portail installé en 0.14.0 (base SQLite) à PostgreSQL sans rien perdre : comptes du client et
leurs secrets (qui n'existent que sur le portail), journal d'audit chaîné et scellé, suivi de la synchronisation
(versions reçues, saisies en attente). Les lignes sont recopiées telles quelles, table par table, dans l'ordre des
clés étrangères ; rien n'est recalculé.

Contrôles : les deux bases sont au même niveau de migration Alembic, la base cible est vide, et après la copie chaque
table compte autant de lignes des deux côtés ; le journal d'audit copié est vérifié (chaîne intacte).
[PDIS IV.3.6 ; ISO/IEC 27002:2022 8.13 ; ADR-0038]"""
from __future__ import annotations

from sqlalchemy import Integer, func, inspect, select, text
from sqlalchemy.exc import SQLAlchemyError

from . import audit, portee
from .db import Base, annoncer_systeme, make_engine, make_session_factory

LOT = 500
ALEMBIC = "alembic_version"


class CopieError(Exception):
    pass


def _niveau(conn) -> str | None:
    if not inspect(conn).has_table(ALEMBIC):
        return None
    return conn.execute(text(f"SELECT version_num FROM {ALEMBIC}")).scalar()


def _compte(conn, table) -> int:
    return conn.execute(select(func.count()).select_from(table)).scalar_one()


def copier(source_url: str, cible_url: str) -> dict:
    """Copie toutes les tables de `source_url` dans `cible_url` (vide, migrée au même niveau). Rend le nombre de
    lignes copiées par table. Une base injoignable ou une URL invalide donne une CopieError, sans l'URL (elle peut
    contenir un mot de passe)."""
    try:
        # Portée système annoncée à PostgreSQL : la copie lit et écrit toutes les lignes (Row-Level Security).
        src = annoncer_systeme(make_engine(source_url, immediate=False))
    except SQLAlchemyError as exc:
        raise CopieError(f"URL de la base source invalide ({type(exc).__name__}).") from None
    try:
        dst = annoncer_systeme(make_engine(cible_url, immediate=False))
    except SQLAlchemyError as exc:
        src.dispose()
        raise CopieError(f"URL de la base cible invalide ({type(exc).__name__}).") from None
    try:
        return _copier(src, dst)
    except SQLAlchemyError as exc:
        raise CopieError(f"Erreur de la base de données pendant la copie ({type(exc).__name__}) : vérifier que les "
                         "deux bases sont joignables.") from None
    finally:
        src.dispose()
        dst.dispose()


def _copier(src, dst) -> dict:
    tables = Base.metadata.sorted_tables
    noms = {t.name for t in tables}
    with src.connect() as s, dst.connect() as d:
        ns, nd = _niveau(s), _niveau(d)
        if ns is None or nd is None:
            raise CopieError("Les deux bases doivent être migrées (alembic upgrade head) avant la copie.")
        if ns != nd:
            raise CopieError(f"Niveaux de migration différents : source {ns}, cible {nd}. Mettre les deux à jour.")
        inconnues = set(inspect(s).get_table_names()) - noms - {ALEMBIC}
        if inconnues:
            raise CopieError("Tables inconnues de cette version dans la source : " + ", ".join(sorted(inconnues)))
        if d.dialect.name == "postgresql" and not d.execute(text(
                "SELECT pg_get_userbyid(c.relowner) = current_user OR (SELECT rolsuper FROM pg_roles "
                "WHERE rolname = current_user) FROM pg_class c WHERE c.oid = 'tickets'::regclass")).scalar():
            # Rôles séparés (ADR-0045) : la copie remet les séquences à niveau, ce que le rôle applicatif ne peut pas.
            raise CopieError("La copie demande le rôle propriétaire des tables de la base cible : régler "
                             "KERYX_DATABASE_URL_MIGRATIONS (docs/exploitation.md, « Rôles PostgreSQL »).")
        pleines = [t.name for t in tables if _compte(d, t)]
        if pleines:
            raise CopieError("La base cible n'est pas vide (" + ", ".join(pleines[:5]) + ") : partir d'une base neuve.")
    copies: dict[str, int] = {}
    with src.connect() as s, dst.begin() as d:
        for t in tables:
            n = 0
            res = s.execution_options(stream_results=True).execute(select(t))
            while lot := res.mappings().fetchmany(LOT):
                d.execute(t.insert(), [dict(r) for r in lot])
                n += len(lot)
            copies[t.name] = n
        if d.dialect.name == "postgresql":
            # Les numéros automatiques reprennent après la plus grande valeur copiée.
            for t in tables:
                for c in t.primary_key.columns:
                    if isinstance(c.type, Integer) and c.autoincrement in (True, "auto"):
                        seq = d.execute(text("SELECT pg_get_serial_sequence(:t, :c)"),
                                        {"t": t.name, "c": c.name}).scalar()
                        if seq:
                            d.execute(text(f'SELECT setval(:s, COALESCE((SELECT MAX("{c.name}") FROM "{t.name}"), 1), '
                                           f'(SELECT MAX("{c.name}") FROM "{t.name}") IS NOT NULL)'), {"s": seq})
    with src.connect() as s, dst.connect() as d:
        ecarts = [t.name for t in tables if _compte(s, t) != _compte(d, t)]
    if ecarts:
        raise CopieError("Nombre de lignes différent après la copie : " + ", ".join(ecarts))
    db = portee.session_systeme(make_session_factory(dst), "copie de la base")
    try:
        ok, rompu = audit.verify_chain(db)
    finally:
        db.close()
    if not ok:
        raise CopieError(f"Journal d'audit rompu dans la base copiée (entrée {rompu}).")
    return copies
