"""Migrations sous verrou (ADR-0048, lot 4, constat A4) : deux lancements simultanés des migrations sur la même base
PostgreSQL réussissent tous les deux, le second attend le premier puis ne fait rien. Sans effet sous SQLite.
[OWASP ASVS 5.0.0 15.4.1 à 15.4.3 : accès sûrs aux objets partagés, repris de l'ADR-0048 section 2]"""
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import text

from keryx import roles_pg
from keryx.db import VERROU_MIGRATIONS, MigrationEnCours, make_engine, verrou_migrations

from .conftest import PG_APPLICATION, PG_PROPRIETAIRE, _pg_creer, _pg_database, _pg_url

ROOT = Path(__file__).parents[1]
TETE = ScriptDirectory(str(ROOT / "migrations")).get_current_head()
postgresql = pytest.mark.skipif(not os.environ.get("KERYX_TEST_PG_URL"), reason="PostgreSQL requis (KERYX_TEST_PG_URL)")


def _cfg() -> Config:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    return cfg


def _env(url: str, proprietaire: str | None = None) -> dict:
    env = {k: v for k, v in os.environ.items() if k != "KERYX_DATABASE_URL_MIGRATIONS"}
    env.update(KERYX_DATABASE_URL=url, PYTHONPATH=str(ROOT), PYTHONWARNINGS="ignore")
    if proprietaire:
        env["KERYX_DATABASE_URL_MIGRATIONS"] = proprietaire
    return env


def _ensemble(commandes: list[list[str]], env: dict) -> list[subprocess.CompletedProcess]:
    """Lance les commandes en même temps, chacune dans son processus, et attend leur fin."""
    lances = [subprocess.Popen(c, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
              for c in commandes]
    return [subprocess.CompletedProcess(p.args, p.wait(timeout=300), p.stdout.read()) for p in lances]


def _niveau(url: str) -> str:
    engine = make_engine(url)
    try:
        with engine.connect() as c:
            return c.execute(text("SELECT version_num FROM alembic_version")).scalar()
    finally:
        engine.dispose()


@pytest.fixture
def base():
    url, drop = _pg_database()
    yield url
    import gc
    gc.collect()
    drop()


MIGRER = [sys.executable, "-m", "alembic", "upgrade", "head"]


@postgresql
def test_deux_migrations_simultanees_d_une_base_vide_reussissent(base):
    """Essai E1 de l'ADR-0048 : sans verrou, l'une des deux échoue (UniqueViolation sur pg_type)."""
    resultats = _ensemble([MIGRER, MIGRER, MIGRER], _env(base))
    assert [r.returncode for r in resultats] == [0, 0, 0], "\n".join(r.stdout[-1500:] for r in resultats)
    assert _niveau(base) == TETE


@postgresql
def test_deux_mises_a_jour_simultanees_reussissent(base, monkeypatch):
    """Essai R3 de l'ADR-0048 : base à la révision précédente, deux mises à jour lancées ensemble."""
    monkeypatch.setenv("KERYX_DATABASE_URL", base)
    monkeypatch.delenv("KERYX_DATABASE_URL_MIGRATIONS", raising=False)
    command.upgrade(_cfg(), "head")
    command.downgrade(_cfg(), "-1")
    assert _niveau(base) != TETE
    resultats = _ensemble([MIGRER, MIGRER], _env(base))
    assert [r.returncode for r in resultats] == [0, 0], "\n".join(r.stdout[-1500:] for r in resultats)
    assert _niveau(base) == TETE


@postgresql
def test_kit_sur_deux_machines_roles_puis_migrations():
    """Le service « migrations » du kit (keryx roles-base, puis alembic upgrade head) lancé deux fois ensemble sur une
    base neuve, puis le service keryx qui relance la migration avec le rôle applicatif : tout réussit."""
    import uuid
    nom = "keryx_t_" + uuid.uuid4().hex[:12]
    drop = _pg_creer(nom)
    try:
        application, proprietaire = _pg_url(nom, PG_APPLICATION), _pg_url(nom, PG_PROPRIETAIRE)
        service = ["sh", "-c", f"{sys.executable} -m keryx.cli roles-base && {sys.executable} -m alembic upgrade head"]
        resultats = _ensemble([service, service], _env(application, proprietaire))
        assert [r.returncode for r in resultats] == [0, 0], "\n".join(r.stdout[-1500:] for r in resultats)
        assert _niveau(proprietaire) == TETE
        assert roles_pg.etat(proprietaire, application) == []
        # Service keryx : même commande, rôle applicatif seul ; schéma à jour, rien à faire.
        resultats = _ensemble([MIGRER, MIGRER], _env(application))
        assert [r.returncode for r in resultats] == [0, 0], "\n".join(r.stdout[-1500:] for r in resultats)
    finally:
        import gc
        gc.collect()
        drop()


@postgresql
def test_la_migration_attend_le_verrou_puis_passe(base, monkeypatch, capfd):
    monkeypatch.setenv("KERYX_DATABASE_URL", base)
    monkeypatch.delenv("KERYX_DATABASE_URL_MIGRATIONS", raising=False)
    engine = make_engine(base)
    tenu, lacher = threading.Event(), threading.Event()

    def tenir():
        with engine.begin() as c:
            verrou_migrations(c, 0)
            tenu.set()
            lacher.wait(30)
    fil = threading.Thread(target=tenir)
    fil.start()
    try:
        assert tenu.wait(10)
        # Délai dépassé : échec net, rien n'est modifié.
        monkeypatch.setenv("KERYX_MIGRATIONS_ATTENTE_S", "1")
        with pytest.raises(MigrationEnCours, match="KERYX_MIGRATIONS_ATTENTE_S"):
            command.upgrade(_cfg(), "head")
        with engine.connect() as c:
            assert c.execute(text("SELECT to_regclass('tickets')")).scalar() is None
        # Le verrou est rendu pendant l'attente : la migration passe.
        monkeypatch.setenv("KERYX_MIGRATIONS_ATTENTE_S", "60")
        debut = time.monotonic()
        threading.Timer(1.5, lacher.set).start()
        command.upgrade(_cfg(), "head")
        assert time.monotonic() - debut >= 1.4
        assert "Une autre migration de cette base est en cours" in capfd.readouterr().err
    finally:
        lacher.set()
        fil.join()
        engine.dispose()
    assert _niveau(base) == TETE


@postgresql
def test_le_verrou_est_rendu_a_la_fin_de_la_transaction(base):
    engine = make_engine(base)
    try:
        with engine.begin() as c:
            verrou_migrations(c, 0)
            assert c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted")).scalar() == 1
        with engine.begin() as c:       # rendu : repris aussitôt, par une autre transaction
            verrou_migrations(c, 0)
            cle = c.execute(text("SELECT (classid::bigint << 32) | objid::bigint FROM pg_locks "
                                 "WHERE locktype = 'advisory'")).scalar()
            assert cle == VERROU_MIGRATIONS
    finally:
        engine.dispose()


def test_sqlite_aucun_verrou(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path}/x.db")
    with engine.begin() as c:
        verrou_migrations(c, 0)          # aucune requête : la fonction n'existe pas sous SQLite
