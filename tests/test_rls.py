"""Rôles PostgreSQL séparés et Row-Level Security (ADR-0045 ; PDIS IV.3.8.g, PRIS IV.3.d).

La base applique elle-même le cloisonnement par client, sous les filtres des routes et sous le filtre de l'ORM :

1. SQL brut : une requête `text()`, que le filtre de l'ORM ne voit pas, ne lit et ne modifie que les lignes des
   clients de la portée, tables filles comprises ; sans portée, aucune ligne ; la portée ne suit pas la connexion
   rendue au pool.
2. Rôles : le rôle applicatif ne peut ni modifier le schéma ni se soustraire aux politiques.
3. Contrôle par mutation : filtre des routes et filtre de l'ORM retirés ensemble, la matrice de cloisonnement passe
   encore ; les politiques retirées à leur tour, la même mutation fuit.
4. Migration 0044 : mêmes politiques que celles calculées d'après le modèle ; toute table du modèle est classée.
5. Installation à un seul rôle, commande `keryx roles-base`, absence d'effet sous SQLite.
Les essais qui demandent PostgreSQL ne tournent qu'avec KERYX_TEST_PG_URL.
(Auto-contrôle : ne remplace pas un test d'intrusion.)"""
import gc
import os
import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from keryx import models as M
from keryx import portee, rls, roles_pg
from keryx.api import create_app
from keryx.cli import main as cli_main
from keryx.config import Settings
from keryx.db import Base, make_engine, make_session_factory

from . import test_cloisonnement_matrice as matrice
from .conftest import (ALERT_SSH_BRUTEFORCE, PG_MOT_DE_PASSE, PG_PROPRIETAIRE, SECRET_KEY, _pg_admin, _pg_database,
                       _pg_url, ingest, login, session_de_test)

RACINE = Path(__file__).parents[1]
PG = bool(os.environ.get("KERYX_TEST_PG_URL"))
postgresql = pytest.mark.skipif(not PG, reason="PostgreSQL requis (KERYX_TEST_PG_URL)")


@pytest.fixture
def app(settings):
    for cle, valeur in {"llm_actif": True, "llm_poll_s": 0, "virustotal_enabled": True,
                        "tsa_url": "https://127.0.0.1:9/"}.items():
        setattr(settings, cle, valeur)
    return create_app(settings)


@pytest.fixture
def deux_clients(app, db, world):
    ids = matrice.semer(app, db, world)
    db.rollback()
    return ids


@pytest.fixture
def session(app):
    """Session de l'application (rôle applicatif sous PostgreSQL), sans portée : au test de l'annoncer."""
    s = app.state.SessionLocal()
    yield s
    s.close()


def _alembic(monkeypatch, url: str, quoi: str = "upgrade", cible: str = "head", application: str | None = None):
    """Alembic avec `url` pour rôle propriétaire ; `application` : URL du rôle applicatif (rôles séparés)."""
    if application:
        monkeypatch.setenv("KERYX_DATABASE_URL", application)
        monkeypatch.setenv("KERYX_DATABASE_URL_MIGRATIONS", url)
    else:
        monkeypatch.setenv("KERYX_DATABASE_URL", url)
        monkeypatch.delenv("KERYX_DATABASE_URL_MIGRATIONS", raising=False)
    cfg = Config(str(RACINE / "alembic.ini"))
    cfg.set_main_option("script_location", str(RACINE / "migrations"))
    getattr(command, quoi)(cfg, cible)


def _lignes_de(db, client_id: str) -> dict[str, list]:
    """Clés primaires des lignes d'un client dans chaque table protégée, relevées en portée système."""
    lignes = {}
    for table in rls.tables_protegees(Base.metadata):
        if table in portee.FERMEES:      # aucun client désigné : essai dédié dans test_serveur_partage.py
            continue
        pk = ", ".join(f"x.{c.name}" for c in Base.metadata.tables[table].primary_key)
        if table in rls.FILLES:
            parente, colonne = rls.FILLES[table]
            sql = f"SELECT {pk} FROM {table} x JOIN {parente} p ON p.id = x.{colonne} WHERE p.tenant_id = :c"
        else:
            sql = f"SELECT {pk} FROM {table} x WHERE x.tenant_id = :c"
        lignes[table] = [tuple(r) for r in db.execute(text(sql), {"c": client_id})]
    return lignes


def _visibles(s, table: str, cles: list) -> int:
    """Nombre de ces lignes que la session lit en SQL brut."""
    colonnes = [c.name for c in Base.metadata.tables[table].primary_key]
    vues = 0
    for cle in cles:
        cond = " AND ".join(f"{c} = :k{i}" for i, c in enumerate(colonnes))
        vues += s.execute(text(f"SELECT count(*) FROM {table} WHERE {cond}"),
                          {f"k{i}": v for i, v in enumerate(cle)}).scalar()
    return vues


# ---------------------------------------------------------------- 1. SQL brut
@postgresql
def test_sql_brut_borne_aux_clients_de_la_portee_tables_filles_comprises(db, world, deux_clients, session):
    acme, delta = world["tenants"]["ACME"], world["tenants"]["DELTA"]
    de_delta, d_acme = _lignes_de(db, delta.id), _lignes_de(db, acme.id)
    db.rollback()
    # Le jeu de données couvre les tables filles : sans cela l'essai ne prouverait rien.
    for table in ("tickets", "raw_alerts", "attachments", "comments", "ticket_events", "custody_events",
                  "reglages", "reglage_events", "reglage_preuves", "analyses_llm"):
        assert de_delta[table] and d_acme[table], table
    portee.declarer(session, portee.portee_clients([acme.id]))
    assert session.execute(text("SELECT current_user")).scalar() != PG_PROPRIETAIRE
    for table, cles in de_delta.items():
        assert _visibles(session, table, cles) == 0, f"{table} : ligne de DELTA lue en portée ACME"
    for table, cles in d_acme.items():
        assert _visibles(session, table, cles) == len(cles), f"{table} : ligne d'ACME cachée à sa propre portée"
    # Requêtes d'ensemble, sans condition : seules les lignes d'ACME reviennent.
    assert {r[0] for r in session.execute(text("SELECT tenant_id FROM tickets"))} == {acme.id}
    assert matrice.MARQUE.lower() not in " ".join(
        r[0] for r in session.execute(text("SELECT body_html FROM comments"))).lower()
    assert session.execute(text("SELECT count(*) FROM comments c JOIN tickets t ON t.id = c.ticket_id "
                                "WHERE t.tenant_id = :d"), {"d": delta.id}).scalar() == 0
    # Même chose par la connexion, hors de toute fonction de la session.
    assert {r[0] for r in session.connection().exec_driver_sql("SELECT tenant_id FROM raw_alerts")} == {acme.id}


@postgresql
def test_sans_portee_aucune_ligne_et_systeme_tout(db, world, deux_clients, session):
    delta = world["tenants"]["DELTA"]
    de_delta = _lignes_de(db, delta.id)
    db.rollback()
    for table in rls.tables_protegees(Base.metadata):
        assert session.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0, table
    session.rollback()
    portee.declarer_systeme(session, "essai")
    for table, cles in de_delta.items():
        assert _visibles(session, table, cles) == len(cles), table


@postgresql
def test_portee_admin_ses_tables_et_rien_du_contenu(db, world, deux_clients, session):
    portee.declarer(session, portee.Portee(portee.ADMIN))
    for table in ("tickets", "raw_alerts", "comments", "ticket_events", "attachments", "custody_events",
                  "notifications", "reglages", "reglage_preuves", "analyses_llm"):
        assert session.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0, table
    assert session.execute(text("SELECT count(*) FROM api_keys")).scalar() == 2
    total = db.execute(text("SELECT count(*) FROM audit_log")).scalar()
    db.rollback()
    assert total and session.execute(text("SELECT count(*) FROM audit_log")).scalar() == total
    # Lignes communes : modèles sans client lisibles, modèles d'un client non.
    assert session.execute(text("SELECT count(*) FROM templates WHERE tenant_id IS NOT NULL")).scalar() == 0


@postgresql
def test_ecritures_en_sql_brut_refusees_hors_portee(db, world, deux_clients, session):
    acme, delta = world["tenants"]["ACME"], world["tenants"]["DELTA"]
    t_delta = db.scalars(select(M.Ticket).where(M.Ticket.tenant_id == delta.id)).first()
    auteur = world["users"]["analyst_acme"].id
    db.rollback()
    portee.declarer(session, portee.portee_clients([acme.id]))
    # Modifier ou supprimer : la ligne de l'autre client n'existe pas pour cette transaction.
    assert session.execute(text("UPDATE tickets SET title = 'x' WHERE id = :i"), {"i": t_delta.id}).rowcount == 0
    assert session.execute(text("DELETE FROM comments WHERE ticket_id = :i"), {"i": t_delta.id}).rowcount == 0
    assert session.execute(text("DELETE FROM ticket_events")).rowcount >= 0
    session.rollback()
    # Insérer dans une table fille, sous le ticket d'un autre client : refusé par la politique.
    portee.declarer(session, portee.portee_clients([acme.id]))
    with pytest.raises(DBAPIError, match="row-level security"):
        session.execute(text("INSERT INTO comments (id, ticket_id, author_id, body_html, visible_client, created_at) "
                             "VALUES (:id, :t, :a, 'x', false, now())"),
                        {"id": str(uuid.uuid4()), "t": t_delta.id, "a": auteur})
    session.rollback()
    # Déplacer une ligne de son client vers un autre : refusé aussi (WITH CHECK).
    portee.declarer(session, portee.portee_clients([acme.id]))
    with pytest.raises(DBAPIError, match="row-level security"):
        session.execute(text("UPDATE tickets SET tenant_id = :d WHERE tenant_id = :a"), {"d": delta.id, "a": acme.id})
    session.rollback()
    assert db.scalars(select(M.Ticket).where(M.Ticket.id == t_delta.id)).one().title == t_delta.title
    assert db.execute(text("SELECT count(*) FROM ticket_events e JOIN tickets t ON t.id = e.ticket_id "
                           "WHERE t.tenant_id = :d"), {"d": delta.id}).scalar() > 0


@postgresql
def test_journal_d_audit_ecrit_sans_portee_mais_pas_lu(app, db, world, session):
    """Le journal s'écrit de toute session (tracer un refus avant de savoir qui parle) ; il ne se lit pas sans portée."""
    from keryx import audit
    audit.record(session, "essai", "essai.sans_portee")
    session.commit()
    assert session.execute(text("SELECT count(*) FROM audit_log")).scalar() == 0
    session.rollback()
    assert db.execute(text("SELECT count(*) FROM audit_log WHERE action = 'essai.sans_portee'")).scalar() == 1
    assert audit.verify_chain(db) == (True, None)


@postgresql
def test_la_portee_ne_suit_pas_la_connexion_rendue_au_pool(settings, app, db, world, deux_clients):
    """Réglages de transaction (SET LOCAL) : après la transaction, la connexion reprise par une autre session ne
    porte plus rien."""
    engine = make_engine(settings.database_url)
    engine.pool._max_overflow, engine.pool._pool.maxsize = 0, 1      # une seule connexion : elle est forcément reprise
    fabrique = make_session_factory(engine)
    try:
        for fin in ("commit", "rollback", "close"):
            a = portee.session_systeme(fabrique, "essai")
            assert a.execute(text("SELECT count(*) FROM tickets")).scalar() == 4
            pid = a.execute(text("SELECT pg_backend_pid()")).scalar()
            getattr(a, fin)()
            a.close()
            b = fabrique()
            assert b.execute(text("SELECT pg_backend_pid()")).scalar() == pid
            assert b.execute(text("SELECT coalesce(current_setting('keryx.portee', true), '')")).scalar() == ""
            assert b.execute(text("SELECT count(*) FROM tickets")).scalar() == 0
            b.close()
    finally:
        engine.dispose()


@postgresql
def test_la_portee_suit_les_changements_de_la_session(db, world, deux_clients, session):
    """Portée annoncée après le début de la transaction, élargissement d'un bloc, point de reprise annulé : la base
    voit à chaque requête la portée courante de la session."""
    acme, delta = world["tenants"]["ACME"], world["tenants"]["DELTA"]

    def tickets():
        return session.execute(text("SELECT count(*) FROM tickets")).scalar()

    assert session.execute(text("SELECT count(*) FROM users")).scalar() > 0     # transaction ouverte, sans portée
    assert tickets() == 0
    portee.declarer(session, portee.portee_clients([acme.id]))
    assert tickets() == 2
    with portee.systeme(session, "essai"):
        assert tickets() == 4
    assert tickets() == 2
    # Élargissement dans un point de reprise annulé : PostgreSQL rend aux réglages leur valeur d'avant.
    point = session.begin_nested()
    portee.declarer(session, portee.portee_clients([acme.id, delta.id]))
    assert tickets() == 4
    point.rollback()
    assert tickets() == 4                       # la session est toujours en portée ACME et DELTA : renvoyée
    portee.declarer(session, portee.portee_clients([acme.id]))
    point = session.begin_nested()
    with pytest.raises(RuntimeError):
        with portee.systeme(session, "essai"):
            assert tickets() == 4
            raise RuntimeError("erreur dans le bloc")
    point.rollback()
    assert tickets() == 2
    # Erreur SQL dans un bloc élargi : la transaction est condamnée, la suivante repart de la portée de la session.
    with pytest.raises(DBAPIError):
        with portee.systeme(session, "essai"):
            session.execute(text("SELECT * FROM table_inexistante"))
    session.rollback()
    assert tickets() == 2
    session.commit()
    session.info.pop(portee.CLE)
    assert tickets() == 0


# ---------------------------------------------------------------- 2. rôles
@postgresql
@pytest.mark.parametrize("instruction", [
    "CREATE TABLE intrus (id integer)",
    "DROP TABLE comments",
    "ALTER TABLE tickets ADD COLUMN intrus integer",
    "ALTER TABLE tickets DISABLE ROW LEVEL SECURITY",
    "ALTER TABLE tickets NO FORCE ROW LEVEL SECURITY",
    "DROP POLICY keryx_portee ON tickets",
    "CREATE POLICY ouverte ON tickets USING (true)",
    "ALTER POLICY keryx_portee ON tickets USING (true)",
    "TRUNCATE ticket_events",
    "CREATE INDEX intrus ON tickets (title)",
    "CREATE SCHEMA intrus",
    "CREATE FUNCTION intrus() RETURNS integer LANGUAGE sql AS 'SELECT 1'",
    f"SET ROLE {PG_PROPRIETAIRE}",
    "ALTER ROLE CURRENT_USER BYPASSRLS",
    "UPDATE alembic_version SET version_num = '0001'",
    "INSERT INTO alembic_version (version_num) VALUES ('0001')",
    "SELECT setval(pg_get_serial_sequence('sync_file', 'id'), 1)",
])
def test_role_applicatif_sans_droit_sur_le_schema_ni_sur_les_politiques(settings, app, monkeypatch, instruction):
    if "alembic_version" in instruction:
        _alembic(monkeypatch, settings.database_url_migrations, "stamp", application=settings.database_url)
    engine = make_engine(settings.database_url)
    try:
        with engine.connect() as c:
            with pytest.raises(DBAPIError) as refus:
                c.execute(text(instruction))
        assert refus.value.orig.sqlstate in ("42501", "0A000"), refus.value     # droit insuffisant
    finally:
        engine.dispose()


@postgresql
def test_role_applicatif_ne_peut_pas_ecarter_la_rls(settings, app, db, world, deux_clients):
    """row_security = off ne désactive rien : la requête est refusée au lieu de rendre toutes les lignes."""
    engine = make_engine(settings.database_url)
    try:
        with engine.connect() as c:
            assert roles_pg.controler(c, roles_pg.nom_du_role(settings.database_url)) == []
            assert c.execute(text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")).scalar() is False
            assert c.execute(text("SELECT count(*) FROM tickets")).scalar() == 0
            c.execute(text("SET row_security = off"))
            with pytest.raises(DBAPIError, match="row-level security"):
                c.execute(text("SELECT count(*) FROM tickets"))
    finally:
        engine.dispose()
    # Le rôle propriétaire, sans droit de superutilisateur, est soumis aux politiques lui aussi (FORCE).
    engine = make_engine(settings.database_url_migrations)
    try:
        with engine.connect() as c:
            assert c.execute(text("SELECT count(*) FROM tickets")).scalar() == 0
            assert c.execute(text("SELECT count(*) FROM comments")).scalar() == 0
    finally:
        engine.dispose()


# ---------------------------------------------------------------- 3. contrôle par mutation
@pytest.fixture
def filtres_retires(monkeypatch, world):
    """Double mutation : la fonction d'accès des routes répond « tous les clients » (première barrière), et le filtre
    de l'ORM n'ajoute plus aucune condition ni ne refuse aucune écriture (seconde barrière). La portée de la session
    reste celle du compte : elle est toujours annoncée à la base."""
    tous = [t.id for t in world["tenants"].values()]
    monkeypatch.setattr(portee, "clients_visibles", lambda user: tous)
    monkeypatch.setattr(portee.Filtre, "critere", staticmethod(lambda classe, table, p: None))
    monkeypatch.setattr(portee.Portee, "admet", lambda self, table, tenant_id: True)


@postgresql
@pytest.mark.parametrize("acteur", ["manager_acme", "analyst_acme", "client_acme"])
def test_routes_et_orm_prives_de_leur_filtre_la_rls_tient(app, db, world, deux_clients, filtres_retires, acteur):
    """Aucun objet de DELTA n'est lu : la base ne rend pas ses lignes à une transaction en portée ACME."""
    c = login(app, db, acteur)
    delta = deux_clients["DELTA"]
    for chemin in (f"/api/v1/tickets/{delta['ref']}",
                   f"/api/v1/attachments/{delta['attachment_id']}/content",
                   f"/api/v1/attachments/{delta['attachment_id']}/custody"):
        r = c.get(chemin)
        assert r.status_code in (403, 404), f"{chemin} : {r.status_code}"
        assert matrice.MARQUE.lower() not in r.text.lower()
    r = c.get("/api/v1/tickets")
    assert r.status_code == 200 and matrice.MARQUE.lower() not in r.text.lower() and "DELTA-" not in r.text
    assert c.get(f"/api/v1/tickets/{deux_clients['ACME']['ref']}").status_code == 200      # son client : inchangé


@postgresql
@pytest.mark.parametrize("acteur", ["manager_acme", "analyst_acme", "client_acme"])
def test_matrice_de_cloisonnement_sous_la_double_mutation(app, db, world, deux_clients, filtres_retires, acteur):
    """La matrice complète, rejouée sans les deux premières barrières : 403 ou 404 partout, réponse identique à celle
    d'un objet inexistant, données de DELTA inchangées."""
    matrice.test_aucun_compte_d_un_client_n_atteint_un_objet_d_un_autre(app, db, world, deux_clients, acteur)


def test_la_double_mutation_fuit_sans_la_rls(settings, app, db, world, deux_clients, filtres_retires):
    """Témoin : la même double mutation laisse lire le ticket et la chaîne de possession d'un autre client quand la
    base n'applique pas de politique (SQLite ; PostgreSQL une fois les politiques retirées par le propriétaire).
    C'est donc bien la Row-Level Security qui tient ci-dessus."""
    if PG:
        engine = make_engine(settings.database_url_migrations)
        with engine.begin() as c:
            rls.retirer(c)
        engine.dispose()
    c = login(app, db, "analyst_acme")
    delta = deux_clients["DELTA"]
    r = c.get(f"/api/v1/tickets/{delta['ref']}")
    assert r.status_code == 200 and matrice.MARQUE.lower() in r.text.lower()
    assert c.get(f"/api/v1/attachments/{delta['attachment_id']}/custody").status_code == 200


# ---------------------------------------------------------------- 4. migration et recensement
def test_toute_table_du_modele_est_classee():
    """À client (politique sur tenant_id), fille (politique par sa table parente), fermée (système seul) ou sans politique :
    une table nouvelle oblige à choisir, et une table à client nouvelle demande une migration (essai suivant)."""
    tables = set(Base.metadata.tables)
    a_client, filles, sans = set(rls.tables_a_client(Base.metadata)), set(rls.FILLES), set(rls.SANS_RLS)
    fermees = set(portee.FERMEES)
    assert a_client | filles | sans | fermees == tables, tables ^ (a_client | filles | sans | fermees)
    assert len(a_client) + len(filles) + len(sans) + len(fermees) == len(tables)      # aucune table dans deux catégories
    assert a_client == set(portee.Filtre(Base).classes())          # les mêmes que le filtre de l'ORM
    assert len(a_client) == 28 and len(filles) == 6
    for table, (parente, colonne) in rls.FILLES.items():
        col = Base.metadata.tables[table].c[colonne]
        assert parente in a_client and not col.nullable
        assert {fk.column.table.name for fk in col.foreign_keys} == {parente}
    # Une table sans politique qui désigne un ticket ou un client par clé étrangère serait un oubli.
    for table in sans - {"user_tenants"}:
        cibles = {fk.column.table.name for c in Base.metadata.tables[table].c for fk in c.foreign_keys}
        assert not (cibles & (a_client - {"timestamps"})), table


@postgresql
def test_migration_0044_pose_les_politiques_du_modele(settings, app, monkeypatch):
    """Base migrée par Alembic et base créée d'après le modèle (keryx/rls.py) : mêmes tables protégées, mêmes
    politiques, mot pour mot. Une table à client ajoutée au modèle sans migration fait échouer cet essai."""
    url, drop = _pg_database()
    try:
        _alembic(monkeypatch, url)
        migre, modele = make_engine(url), make_engine(settings.database_url_migrations)
        with migre.connect() as a, modele.connect() as b:
            assert rls.defauts(a) == [] and rls.defauts(b) == []
            ea, eb = rls.etat(a), rls.etat(b)
            ea.pop("alembic_version")
            assert ea == eb
            protegees = {t for t, e in ea.items() if e["active"]}
            assert protegees == set(rls.tables_protegees(Base.metadata))
            assert all(e["forcee"] for t, e in ea.items() if t in protegees)
            assert set(ea["audit_log"]["politiques"]) == {rls.POLITIQUE, rls.POLITIQUE_JOURNAL}
        migre.dispose(); modele.dispose()
        _alembic(monkeypatch, url, "downgrade", "0043")
        migre = make_engine(url)
        with migre.connect() as a:
            assert not any(e["active"] or e["forcee"] or e["politiques"] for e in rls.etat(a).values())
        migre.dispose()
    finally:
        gc.collect()
        drop()


# ---------------------------------------------------------------- 5. installations
@postgresql
def test_installation_a_un_seul_role_proprietaire_soumis_aux_politiques(monkeypatch, tmp_path, alert):
    """Sans KERYX_DATABASE_URL_MIGRATIONS : un seul rôle, propriétaire des tables, sert les migrations et
    l'application, comme avant la 0.19.0. Les politiques sont forcées : elles s'appliquent à lui aussi."""
    url, drop = _pg_database()
    try:
        _alembic(monkeypatch, url)
        app = create_app(Settings(database_url=url, secret_key=SECRET_KEY, auto_create_schema=False,
                                  cookie_secure=False, web_dist=str(tmp_path / "x"), attachments_dir=str(tmp_path / "pj"),
                                  taches="aucune"))
        assert TestClient(app).get("/healthz").status_code == 200
        db = session_de_test(app.state.SessionLocal)
        from keryx import security
        cles = {}
        for cle in ("ACME", "DELTA"):
            t = M.Tenant(key=cle, name=cle)
            db.add(t); db.flush()
            clair, prefixe, empreinte = security.new_api_key()
            db.add(M.ApiKey(tenant_id=t.id, name="wazuh", prefix=prefixe, key_hash=empreinte))
            cles[cle] = (t.id, clair)
        db.commit()
        for cle in cles:
            assert ingest(app, cles[cle][1], alert(ALERT_SSH_BRUTEFORCE)).status_code == 201
        db.close()
        s = app.state.SessionLocal()
        assert s.execute(text("SELECT count(*) FROM tickets")).scalar() == 0
        assert s.execute(text("SELECT count(*) FROM ticket_events")).scalar() == 0
        portee.declarer(s, portee.portee_clients([cles["ACME"][0]]))
        assert {r[0] for r in s.execute(text("SELECT tenant_id FROM tickets"))} == {cles["ACME"][0]}
        assert s.execute(text("SELECT count(DISTINCT ticket_id) FROM ticket_events")).scalar() == 1
        s.close()
        app.state.engine.dispose()
    finally:
        gc.collect()
        drop()


@postgresql
def test_roles_base_puis_migrations_puis_application(monkeypatch, tmp_path, capsys, alert):
    """Parcours du kit Docker : `keryx roles-base` crée le rôle applicatif, Alembic migre avec le rôle propriétaire et
    accorde les droits des tables qu'il crée, l'application tourne avec le rôle applicatif. Rejouable."""
    import psycopg
    url, drop = _pg_database()
    base = url.rsplit("/", 1)[1].split("?")[0]
    role = "keryx_test_cli_" + uuid.uuid4().hex[:8]
    appli = _pg_url(base, role)
    try:
        monkeypatch.setenv("KERYX_DATABASE_URL", appli)
        monkeypatch.setenv("KERYX_DATABASE_URL_MIGRATIONS", url)
        monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
        assert cli_main(["roles-base"]) == 0
        assert f"Rôle applicatif {role} : créé" in capsys.readouterr().out
        _alembic(monkeypatch, url, application=appli)
        assert cli_main(["roles-base"]) == 0                         # rejouable : mise à jour
        sortie = capsys.readouterr()
        assert "mis à jour" in sortie.out and "Row-Level Security active et forcée" in sortie.out and not sortie.err
        assert cli_main(["roles-base", "--etat"]) == 0
        capsys.readouterr()
        # Le mot de passe n'est pas enregistré en clair : empreinte SCRAM-SHA-256.
        _, dsn = _pg_admin()
        with psycopg.connect(dsn) as c:
            secret = c.execute("SELECT rolpassword FROM pg_authid WHERE rolname = %s", (role,)).fetchone()[0]
        assert secret.startswith("SCRAM-SHA-256$") and PG_MOT_DE_PASSE not in secret
        # L'application tourne avec le rôle applicatif, y compris sur les tables créées par la migration.
        app = create_app(Settings(database_url=appli, secret_key=SECRET_KEY, auto_create_schema=False,
                                  cookie_secure=False, web_dist=str(tmp_path / "x"), attachments_dir=str(tmp_path / "pj"),
                                  taches="aucune"))
        assert cli_main(["add-client", "ACME", "ACME Industrie"]) == 0
        assert cli_main(["add-api-key", "ACME", "wazuh"]) == 0
        cle = [ligne for ligne in capsys.readouterr().out.split() if ligne.startswith("kx_")]
        if cle:
            assert ingest(app, cle[0], alert(ALERT_SSH_BRUTEFORCE)).status_code == 201
        engine = make_engine(appli)
        with engine.connect() as c:
            assert c.execute(text("SELECT current_user")).scalar() == role
            assert c.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0055"
            assert roles_pg.controler(c, role) == []
            for interdit in ("ALTER TABLE tickets DISABLE ROW LEVEL SECURITY", "CREATE TEMPORARY TABLE intrus (id integer)"):
                with pytest.raises(DBAPIError):
                    c.execute(text(interdit))
                c.rollback()
        engine.dispose()
        app.state.engine.dispose()
        # Démarrage du conteneur de l'API : « alembic upgrade head » avec le seul rôle applicatif ne fait rien quand
        # la base est à jour, et n'échoue pas.
        _alembic(monkeypatch, appli)
        monkeypatch.setenv("KERYX_DATABASE_URL_MIGRATIONS", url)
        # Défaut signalé : le rôle applicatif devenu superutilisateur.
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute(f"ALTER ROLE {role} BYPASSRLS")
        assert cli_main(["roles-base", "--etat"]) == 1
        assert "BYPASSRLS" in capsys.readouterr().err
        # Le retirer demande un superutilisateur : le propriétaire de l'essai ne l'est pas, la préparation échoue
        # au lieu de continuer avec un rôle qui contourne les politiques.
        assert cli_main(["roles-base"]) == 2
        assert "impossible" in capsys.readouterr().err
    finally:
        gc.collect()
        drop()
        with psycopg.connect(_pg_admin()[1], autocommit=True) as c:
            c.execute(f"DROP ROLE IF EXISTS {role}")


@postgresql
def test_roles_base_refuse_un_seul_role_pour_les_deux_urls(monkeypatch, capsys):
    url = _pg_url("postgres", PG_PROPRIETAIRE)
    monkeypatch.setenv("KERYX_DATABASE_URL", url)
    monkeypatch.setenv("KERYX_DATABASE_URL_MIGRATIONS", url)
    assert cli_main(["roles-base"]) == 2
    assert "distinct" in capsys.readouterr().err


def test_kit_docker_seul_le_service_des_migrations_recoit_le_role_proprietaire():
    """Kit Docker : keryx, worker et sauvegarde se connectent avec le rôle applicatif et attendent la réussite du
    service des migrations, seul à recevoir le mot de passe du rôle propriétaire ; install.sh produit le mot de
    passe du rôle applicatif, y compris pour un .env existant."""
    import yaml
    kit = RACINE / "deploy" / "docker"
    compose = yaml.safe_load((kit / "docker-compose.yml").read_text())
    services = compose["services"]
    m = services["migrations"]
    assert "keryx:${POSTGRES_PASSWORD" in m["environment"]["KERYX_DATABASE_URL_MIGRATIONS"]
    assert "keryx_app:${POSTGRES_APP_PASSWORD" in m["environment"]["KERYX_DATABASE_URL"]
    assert m["restart"] == "no" and "roles-base" in m["command"][-1] and "alembic upgrade head" in m["command"][-1]
    assert m["command"][-1].index("roles-base") < m["command"][-1].index("alembic")
    assert list(m["networks"]) == ["migrations-postgres"] and compose["networks"]["migrations-postgres"]["internal"] is True
    assert m["cap_drop"] == ["ALL"] and m["read_only"] is True and m["user"] == "10001:10001"
    for nom in ("keryx", "worker", "sauvegarde"):
        env = services[nom]["environment"]
        assert "keryx_app:${POSTGRES_APP_PASSWORD" in env["KERYX_DATABASE_URL"], nom
        assert "KERYX_DATABASE_URL_MIGRATIONS" not in env, nom
        assert not any("${POSTGRES_PASSWORD" in str(v) for v in env.values()), nom
        assert "migrations-postgres" not in services[nom]["networks"], nom
    for nom in ("keryx", "sauvegarde"):
        assert services[nom]["depends_on"]["migrations"]["condition"] == "service_completed_successfully"
    assert services["worker"]["depends_on"]["keryx"]["condition"] == "service_healthy"
    install = (kit / "install.sh").read_text()
    assert "POSTGRES_APP_PASSWORD=$(alea 24)" in install                       # installation neuve
    assert 'env_ajouter POSTGRES_APP_PASSWORD "$(alea 24)"' in install         # .env d'une version antérieure
    assert install.index("env_ajouter POSTGRES_APP_PASSWORD") < install.index("dc_init pull keryx")
    assert "POSTGRES_APP_PASSWORD=construction" in install
    assert "POSTGRES_APP_PASSWORD=" in (kit / ".env.example").read_text()


def test_sans_effet_sous_sqlite(tmp_path, monkeypatch, capsys):
    """SQLite : aucune instruction n'est envoyée pour la portée, la commande des rôles ne fait rien, la RLS non plus."""
    url = f"sqlite:///{tmp_path}/s.db"
    engine = make_engine(url)
    Base.metadata.create_all(engine)
    vues = []
    from sqlalchemy import event
    event.listen(engine, "before_cursor_execute", lambda conn, cur, sql, *a: vues.append(sql))
    s = portee.session_systeme(make_session_factory(engine), "essai")
    assert s.scalars(select(M.Ticket)).all() == []
    with portee.systeme(s, "essai"):
        s.execute(text("SELECT 1"))
    s.close()
    assert not any("set_config" in sql for sql in vues)
    with engine.begin() as c:
        assert rls.appliquer(c) == 0
        rls.retirer(c)
    engine.dispose()
    monkeypatch.setenv("KERYX_DATABASE_URL", url)
    monkeypatch.setenv("KERYX_DATABASE_URL_MIGRATIONS", url)
    assert cli_main(["roles-base"]) == 0
    assert "sans objet" in capsys.readouterr().out


def test_url_des_migrations_par_defaut_celle_de_l_application(monkeypatch):
    from keryx.config import url_migrations
    monkeypatch.delenv("KERYX_DATABASE_URL_MIGRATIONS", raising=False)
    monkeypatch.setenv("KERYX_DATABASE_URL", "sqlite:///./x.db")
    assert Settings().database_url_migrations is None and url_migrations(Settings()) == "sqlite:///./x.db"
    monkeypatch.setenv("KERYX_DATABASE_URL_MIGRATIONS", "postgresql+psycopg://proprio:mdp-proprio@h/keryx")
    s = Settings()
    assert url_migrations(s) == "postgresql+psycopg://proprio:mdp-proprio@h/keryx"
    assert "mdp-proprio" not in repr(s)                                  # jamais dans une trace
