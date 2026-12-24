"""Connexions à PostgreSQL robustes (ADR-0048, lot 1, constat A2) : options du moteur, URL à plusieurs hôtes, et
reprise sans erreur après une coupure des connexions ou un redémarrage de la base.
[PDIS IV.5.1.e : disponibilité mesurée des dispositifs ; OWASP ASVS 5.0.0 16.5.2, repris de l'ADR-0048 section 2]"""
import copy
import os
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import make_url

from keryx import backup, security
from keryx.api import create_app
from keryx.config import Settings
from keryx.db import make_engine, make_session_factory, options_postgresql
from keryx.models import ApiKey, Tenant

from .conftest import ALERT_SSH_BRUTEFORCE, SECRET_KEY, ingest, session_de_test

PG = bool(os.environ.get("KERYX_TEST_PG_URL"))
postgresql = pytest.mark.skipif(not PG, reason="PostgreSQL requis (KERYX_TEST_PG_URL)")
URL = "postgresql+psycopg://keryx_app:secret@bd-1/keryx"


def _reglages(**champs) -> Settings:
    return Settings(database_url=URL, secret_key=SECRET_KEY, **champs)


# ---------------------------------------------------------------- options du moteur
def test_options_du_moteur_postgresql_par_defaut(monkeypatch):
    for nom in [n for n in os.environ if n.startswith("KERYX_DB_")]:
        monkeypatch.delenv(nom)
    o = options_postgresql(URL, Settings(database_url=URL))
    assert o["pool_pre_ping"] is True
    assert (o["pool_size"], o["max_overflow"], o["pool_timeout"]) == (5, 10, 30)
    assert o["connect_args"] == {"options": "-c timezone=UTC", "connect_timeout": 5, "keepalives": 1,
                                 "keepalives_idle": 30, "keepalives_interval": 10, "keepalives_count": 3,
                                 "tcp_user_timeout": 30000}


def test_options_du_moteur_reglables_par_l_environnement(monkeypatch):
    for nom, valeur in {"KERYX_DB_POOL_SIZE": "12", "KERYX_DB_MAX_OVERFLOW": "0", "KERYX_DB_POOL_TIMEOUT_S": "7",
                        "KERYX_DB_CONNECT_TIMEOUT_S": "2", "KERYX_DB_KEEPALIVES_IDLE_S": "20",
                        "KERYX_DB_KEEPALIVES_INTERVAL_S": "4", "KERYX_DB_KEEPALIVES_COUNT": "5",
                        "KERYX_DB_TCP_USER_TIMEOUT_MS": "0"}.items():
        monkeypatch.setenv(nom, valeur)
    engine = make_engine(URL)                      # sans réglages donnés : lus dans l'environnement (commandes en ligne)
    assert engine.pool._pre_ping is True
    assert (engine.pool.size(), engine.pool._max_overflow, engine.pool._timeout) == (12, 0, 7)
    o = options_postgresql(URL)
    assert o["connect_args"]["connect_timeout"] == 2 and o["connect_args"]["tcp_user_timeout"] == 0
    assert (o["connect_args"]["keepalives_idle"], o["connect_args"]["keepalives_interval"],
            o["connect_args"]["keepalives_count"]) == (20, 4, 5)


def test_un_parametre_de_l_url_l_emporte_sur_le_reglage():
    url = URL + "?connect_timeout=3&keepalives_idle=99&options=-c%20lock_timeout%3D5000"
    arguments = options_postgresql(url, _reglages())["connect_args"]
    assert "connect_timeout" not in arguments and "keepalives_idle" not in arguments      # ceux de l'URL servent
    assert arguments["keepalives_interval"] == 10
    assert arguments["options"] == "-c timezone=UTC -c lock_timeout=5000"                 # le fuseau UTC reste posé


def test_duree_maximale_d_une_requete_pour_l_application_seulement():
    reglages = _reglages(db_statement_timeout_ms=15000)
    assert options_postgresql(URL, reglages, application=True)["connect_args"]["options"] == \
        "-c timezone=UTC -c statement_timeout=15000"
    # Migrations, sauvegarde, copie de base, roles-base, commandes en ligne : jamais.
    assert options_postgresql(URL, reglages)["connect_args"]["options"] == "-c timezone=UTC"
    # Défaut : aucune durée maximale, même pour l'application.
    assert options_postgresql(URL, _reglages(), application=True)["connect_args"]["options"] == "-c timezone=UTC"


@pytest.mark.parametrize("champ, variable", [("db_pool_size", "KERYX_DB_POOL_SIZE"),
                                             ("db_max_overflow", "KERYX_DB_MAX_OVERFLOW"),
                                             ("db_connect_timeout_s", "KERYX_DB_CONNECT_TIMEOUT_S"),
                                             ("db_statement_timeout_ms", "KERYX_DB_STATEMENT_TIMEOUT_MS")])
def test_reglage_hors_bornes_refuse_en_nommant_la_variable(champ, variable):
    with pytest.raises(ValueError, match=variable):
        options_postgresql(URL, _reglages(**{champ: -1}))
    with pytest.raises(RuntimeError, match=variable):          # l'application refuse de démarrer, sans trace d'appel
        create_app(_reglages(**{champ: -1}))


def test_sqlite_inchange(tmp_path, monkeypatch):
    monkeypatch.setenv("KERYX_DB_POOL_SIZE", "0")              # ni lu ni contrôlé sous SQLite
    engine = make_engine(f"sqlite:///{tmp_path}/x.db")
    assert engine.pool._pre_ping is False
    with engine.connect() as c:
        assert c.execute(text("SELECT 1")).scalar() == 1


# ---------------------------------------------------------------- URL à plusieurs hôtes
@pytest.mark.parametrize("url, hotes, ports", [
    ("postgresql+psycopg://keryx_app:secret@bd-1,bd-2:5432/keryx?target_session_attrs=read-write", "bd-1,bd-2", "5432"),
    ("postgresql+psycopg://keryx_app:secret@/keryx?host=bd-1:5432&host=bd-2:5433&target_session_attrs=read-write",
     "bd-1,bd-2", "5432,5433"),
])
def test_url_a_plusieurs_hotes_lue_par_le_moteur_et_par_la_sauvegarde(url, hotes, ports):
    engine = make_engine(url, settings=_reglages())
    _, parametres = engine.dialect.create_connect_args(engine.url)
    assert (parametres["host"], str(parametres["port"])) == (hotes, ports)
    assert parametres["target_session_attrs"] == "read-write"
    chaine, env = backup._pg_args(url)                        # pg_dump et pg_restore
    assert f"host='{hotes}'" in chaine and f"port='{ports}'" in chaine and "target_session_attrs='read-write'" in chaine
    assert "dbname='keryx'" in chaine and "user='keryx_app'" in chaine


def test_le_mot_de_passe_ne_passe_jamais_en_argument_de_pg_dump():
    chaine, env = backup._pg_args("postgresql+psycopg://keryx:Mot%20de'passe@bd-1/keryx")
    assert "Mot" not in chaine and "password" not in chaine
    assert env["PGPASSWORD"] == "Mot de'passe"


def _deux_fois_le_meme_serveur(url: str) -> str | None:
    """URL à deux hôtes qui désignent le serveur de `url` (forme `?host=hôte:port&host=hôte:port`)."""
    u = make_url(url)
    _, p = u.get_dialect()().create_connect_args(u)
    if not p.get("host") or "," in str(p["host"]):
        return None
    hote = f"{p['host']}:{p.get('port', 5432)}"
    requete = {k: v for k, v in u.query.items() if k not in ("host", "port")}
    return u.set(host=None, port=None, query={**requete, "host": (hote, hote), "target_session_attrs": "read-write"}
                 ).render_as_string(hide_password=False)


@postgresql
def test_url_a_plusieurs_hotes_sur_un_vrai_serveur(settings):
    """Le moteur, puis pg_dump avec la chaîne que rend la sauvegarde, se connectent par une URL à deux hôtes et
    `target_session_attrs=read-write` (essai R4 de l'ADR-0048, sans réseau : deux fois le même serveur)."""
    url = _deux_fois_le_meme_serveur(settings.database_url_migrations)
    if url is None:
        pytest.skip("hôte du serveur de test non déterminé")
    engine = make_engine(url)
    try:
        with engine.connect() as c:
            assert c.execute(text("SELECT pg_is_in_recovery()")).scalar() is False
    finally:
        engine.dispose()
    outil = os.environ.get("KERYX_PG_DUMP") or shutil.which("pg_dump")
    if not outil:
        pytest.skip("pg_dump requis")
    chaine, env = backup._pg_args(url)
    r = subprocess.run([outil, "--schema-only", "--file", os.devnull, "--dbname", chaine], env=env,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


# ---------------------------------------------------------------- coupure des connexions, redémarrage de la base
def _alerte(i: int) -> dict:
    a = copy.deepcopy(ALERT_SSH_BRUTEFORCE)
    a["id"] = f"reprise-{i}"
    return a


@postgresql
def test_connexions_fermees_par_le_serveur_aucune_erreur(app, db, world, settings):
    """Le serveur ferme toutes les connexions de l'application (ce que fait un redémarrage ou une bascule) : la
    requête suivante passe, la connexion morte est remplacée avant d'être prêtée. Sans `pool_pre_ping`, erreur 500."""
    assert ingest(app, world["keys"]["ACME"], _alerte(0)).status_code in (200, 201)
    db.rollback()
    base = make_url(settings.database_url).database
    admin = make_engine(os.environ["KERYX_TEST_PG_URL"])
    try:
        with admin.connect() as c:
            fermees = c.execute(text("SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                                     "WHERE datname = :b AND pid <> pg_backend_pid()) t"), {"b": base}).scalar()
    finally:
        admin.dispose()
    assert fermees >= 1
    for i in (1, 2, 3):
        assert ingest(app, world["keys"]["ACME"], _alerte(i)).status_code in (200, 201)
    db.rollback()                                      # la session du test a perdu sa connexion, elle aussi


def _outils_serveur():
    """initdb et pg_ctl : dans le PATH (scripts/pg_tests.py y met ceux de pgserver) ou dans le dossier KERYX_PG_BIN."""
    dossier = os.environ.get("KERYX_PG_BIN")
    trouve = [shutil.which(nom, path=dossier) if dossier else shutil.which(nom) for nom in ("initdb", "pg_ctl")]
    return trouve if all(trouve) else None


@pytest.fixture
def grappe():
    """Grappe PostgreSQL jetable, propre à l'essai, que l'essai peut arrêter et redémarrer : prise Unix seulement."""
    outils = _outils_serveur()
    if not outils:
        pytest.skip("initdb et pg_ctl requis (PATH ou KERYX_PG_BIN)")
    initdb, pg_ctl = outils
    racine = tempfile.mkdtemp(prefix="kx-")
    if len(racine) > 80:                                   # chemin d'une prise Unix : 107 octets au plus
        shutil.rmtree(racine)
        pytest.skip("dossier temporaire trop long pour une prise Unix")
    donnees = str(Path(racine) / "d")
    subprocess.run([initdb, "-D", donnees, "-U", "keryx", "--auth=trust", "-E", "UTF8"], check=True, capture_output=True)

    def commande(action: str):
        subprocess.run([pg_ctl, "-D", donnees, "-w", "-t", "60", "-m", "fast", "-l", str(Path(racine) / "journal"),
                        "-o", f"-k {racine} -c listen_addresses='' -c fsync=off", action],
                       check=True, capture_output=True)
    commande("start")
    try:
        yield f"postgresql+psycopg://keryx@/postgres?host={racine}", commande
    finally:
        subprocess.run([pg_ctl, "-D", donnees, "-w", "-m", "immediate", "stop"], capture_output=True)
        shutil.rmtree(racine, ignore_errors=True)


@pytest.mark.skipif(not PG, reason="PostgreSQL requis (KERYX_TEST_PG_URL)")
def test_redemarrage_de_la_base_aucune_erreur_500(grappe, tmp_path):
    """Essai R2 de l'ADR-0048 : la base redémarre pendant que l'application tourne, au repos puis avec huit requêtes
    simultanées ; aucune réponse 500 ensuite. Base arrêtée : 503, jamais 500."""
    url, commande = grappe
    reglages = Settings(database_url=url, secret_key=SECRET_KEY, cookie_secure=False, auto_create_schema=True,
                        web_dist=str(tmp_path / "x"), attachments_dir=str(tmp_path / "pj"), smtp_host=None,
                        clamav_host=None, taches="aucune", db_connect_timeout_s=2)
    app = create_app(reglages)
    try:
        s = session_de_test(make_session_factory(app.state.engine))
        client = Tenant(key="ACME", name="ACME Industrie")
        s.add(client)
        s.flush()
        cle, prefixe, empreinte = security.new_api_key()
        s.add(ApiKey(tenant_id=client.id, name="wazuh", prefix=prefixe, key_hash=empreinte))
        s.commit()
        s.close()
        assert ingest(app, cle, _alerte(0)).status_code in (200, 201)

        commande("restart")                                             # au repos
        assert [ingest(app, cle, _alerte(i)).status_code for i in (1, 2, 3)] == [200, 200, 200]

        # Huit requêtes simultanées remplissent le pool, puis la base redémarre.
        def salve(debut: int) -> list[int]:
            codes: list[int] = []
            fils = [threading.Thread(target=lambda i=i: codes.append(ingest(app, cle, _alerte(i)).status_code))
                    for i in range(debut, debut + 8)]
            [f.start() for f in fils]
            [f.join() for f in fils]
            return codes
        assert set(salve(10)) <= {200, 201}
        commande("restart")
        assert set(salve(20)) <= {200, 201}

        commande("stop")                                                # base arrêtée : indisponible, pas 500
        r = ingest(app, cle, _alerte(30))
        assert r.status_code == 503 and r.headers["Retry-After"] == "5", r.text
        assert "psycopg" not in r.text and "connection" not in r.text.lower()
        assert TestClient(app).get("/healthz").status_code == 200       # le processus vit
        commande("start")
        assert ingest(app, cle, _alerte(31)).status_code in (200, 201)
    finally:
        app.state.engine.dispose()
