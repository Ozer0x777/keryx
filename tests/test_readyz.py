"""Sonde de disponibilité /readyz (ADR-0048, lot 2, constat A3) : 200 quand la base répond et que son schéma est au
niveau attendu, 503 sinon ; un état, aucun détail ; un contrôle au plus par intervalle et par processus.
[PDIS IV.5.1.e : taux de disponibilité des dispositifs ; OWASP ASVS 5.0.0 16.5.2, repris de l'ADR-0048 section 2]"""
import dataclasses
import threading
import time
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text

from keryx import pret
from keryx.api import create_app
from keryx.config import Settings
from keryx.db import make_engine

from .conftest import SECRET_KEY

ROOT = Path(__file__).parents[1]


def _compter(app) -> list:
    """Remplace le contrôle de la sonde par un contrôle compté ; rend la liste des passages."""
    sonde, passages = app.state.sonde_base, []
    reel = sonde.interroger

    def compte():
        passages.append(time.monotonic())
        return reel()
    sonde.interroger = compte
    return passages


def test_prete_etat_seul_sans_session(app):
    r = TestClient(app).get("/readyz")
    assert r.status_code == 200 and r.json() == {"status": "ok"}
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"          # en-têtes de sécurité comme partout


def test_base_injoignable_503_sans_aucun_detail(app, tmp_path, caplog):
    sonde = app.state.sonde_base
    sonde.engine = make_engine(f"sqlite:///{tmp_path}/absent/keryx.db")       # dossier absent : connexion refusée
    r = TestClient(app).get("/readyz")
    assert r.status_code == 503 and r.json() == {"status": "indisponible"}     # ni message, ni version, ni chemin
    assert "absent" not in r.text and "sqlite" not in r.text.lower()
    assert r.headers["cache-control"] == "no-store"
    assert any("/readyz : indisponible (OperationalError)" in m for m in caplog.messages)   # la cause : au journal
    assert TestClient(app).get("/healthz").json() == {"status": "ok"}          # /healthz reste le signe de vie


def test_un_seul_controle_par_intervalle(app):
    """Vingt requêtes de suite : la base n'est interrogée qu'une fois (la route ne sert pas à la charger)."""
    passages = _compter(app)
    app.state.sonde_base.cache_s = 3600          # une machine lente met plus de deux secondes à servir vingt requêtes
    c = TestClient(app)
    assert [c.get("/readyz").status_code for _ in range(20)] == [200] * 20
    assert len(passages) == 1
    app.state.sonde_base.cache_s = 0.05
    time.sleep(0.1)
    assert c.get("/readyz").status_code == 200 and len(passages) == 2          # résultat périmé : nouveau contrôle


def test_un_retour_de_la_base_est_vu_apres_l_intervalle(app, tmp_path):
    sonde = app.state.sonde_base
    bonne, sonde.engine, sonde.cache_s = sonde.engine, make_engine(f"sqlite:///{tmp_path}/absent/keryx.db"), 0.05
    c = TestClient(app)
    assert c.get("/readyz").status_code == 503
    sonde.engine = bonne
    time.sleep(0.1)
    assert c.get("/readyz").status_code == 200


def test_base_qui_ne_repond_pas_delai_borne_et_un_seul_fil(app):
    """La base ne répond pas : chaque requête rend 503 après le délai, et un seul contrôle reste en cours."""
    sonde, bloque, passages = app.state.sonde_base, threading.Event(), []

    def fige():
        passages.append(1)
        bloque.wait(30)
        return True
    sonde.interroger, sonde.delai_s = fige, 0.3
    codes, debut = [], time.monotonic()
    fils = [threading.Thread(target=lambda: codes.append(TestClient(app).get("/readyz").status_code)) for _ in range(6)]
    [f.start() for f in fils]
    [f.join() for f in fils]
    try:
        assert codes == [503] * 6 and time.monotonic() - debut < 5
        assert len(passages) == 1
    finally:
        bloque.set()
    # Le contrôle finit : son résultat sert aux requêtes suivantes.
    for _ in range(50):
        if TestClient(app).get("/readyz").status_code == 200:
            break
        time.sleep(0.05)
    assert TestClient(app).get("/readyz").status_code == 200


def test_schema_pas_au_niveau_attendu_503(tmp_path, monkeypatch, caplog):
    """Hors des tests, le schéma vient des migrations : une base qui n'est pas à la révision de ce code n'est pas
    prête (ancienne version encore en service après une migration, ou migration pas encore faite)."""
    url = f"sqlite:///{tmp_path}/migre.db"
    monkeypatch.setenv("KERYX_DATABASE_URL", url)
    monkeypatch.delenv("KERYX_DATABASE_URL_MIGRATIONS", raising=False)
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "head")
    app = create_app(Settings(database_url=url, secret_key=SECRET_KEY, auto_create_schema=False, cookie_secure=False,
                              web_dist=str(tmp_path / "x"), taches="aucune"))
    app.state.sonde_base.cache_s = 0
    c = TestClient(app)
    assert c.get("/readyz").status_code == 200
    engine = make_engine(url)
    with engine.begin() as conn:
        conn.execute(text("UPDATE alembic_version SET version_num = '0045'"))
    r = c.get("/readyz")
    assert r.status_code == 503 and r.json() == {"status": "indisponible"}
    assert any("schéma au niveau 0045" in m for m in caplog.messages)
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE alembic_version"))                       # base jamais migrée
    assert c.get("/readyz").status_code == 503
    engine.dispose()


def test_niveau_attendu_est_la_tete_des_migrations():
    from alembic.script import ScriptDirectory
    assert pret.niveau_attendu() == ScriptDirectory(str(ROOT / "migrations")).get_current_head()


def test_portail_la_sonde_repond_aussi(settings):
    app = create_app(dataclasses.replace(settings, mode="portail", portail_client="ACME"))
    assert TestClient(app).get("/readyz").json() == {"status": "ok"}
