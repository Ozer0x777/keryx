"""Copie d'une base Keryx dans une base PostgreSQL vide (ADR-0038) : passage d'un portail 0.14.0 de SQLite à
PostgreSQL sans perte. Sous `KERYX_TEST_PG_URL`, la cible est une vraie base PostgreSQL.
[PDIS IV.3.6 ; ISO/IEC 27002:2022 8.13]"""
import gc
import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import func, select

from keryx import audit, copie_base
from keryx.cli import main as cli_main
from keryx.db import make_engine, make_session_factory
from keryx.models import AuditEntry, SyncFile, Ticket, User

from .conftest import ALERT_SSH_BRUTEFORCE, SECRET_KEY, _pg_database, ingest, login, session_de_test

RACINE = Path(__file__).parents[1]


def _alembic(monkeypatch, url: str, quoi: str, cible: str = "head") -> None:
    monkeypatch.setenv("KERYX_DATABASE_URL", url)
    cfg = Config(str(RACINE / "alembic.ini"))
    cfg.set_main_option("script_location", str(RACINE / "migrations"))
    getattr(command, quoi)(cfg, cible)


@pytest.fixture
def cible(tmp_path, monkeypatch):
    """Base neuve migrée au dernier niveau : PostgreSQL si la suite tourne sur PostgreSQL, SQLite sinon."""
    drop = None
    url = f"sqlite:///{tmp_path}/cible.db"
    if os.environ.get("KERYX_TEST_PG_URL"):
        url, drop = _pg_database()
    _alembic(monkeypatch, url, "upgrade")
    yield url
    if drop:
        gc.collect()
        drop()


@pytest.fixture
def source(app, db, world, settings, monkeypatch):
    """Base d'une instance en service : tickets, connexions (journal d'audit), file d'envoi."""
    assert ingest(app, world["keys"]["ACME"], ALERT_SSH_BRUTEFORCE).status_code in (200, 201)
    login(app, db, "analyst_acme")
    db.add_all([SyncFile(kind="ticket", objet_id=None) for _ in range(3)])
    db.commit()
    # Schéma créé par les modèles : marqué au dernier niveau, par le rôle propriétaire (rôles séparés sous PostgreSQL).
    _alembic(monkeypatch, settings.database_url_migrations or settings.database_url, "stamp")
    return settings.database_url


def _session(url):
    return session_de_test(make_session_factory(make_engine(url, immediate=False)))


def test_copie_complete_et_journal_verifie(source, cible, db):
    copies = copie_base.copier(source, cible)
    assert copies["tickets"] >= 1 and copies["audit_log"] >= 1 and copies["sync_file"] == 3
    c = _session(cible)
    try:
        for modele in (Ticket, User, AuditEntry, SyncFile):
            assert c.scalar(select(func.count()).select_from(modele)) == db.scalar(select(func.count()).select_from(modele))
        assert audit.verify_chain(c) == (True, None)
        # Les numéros automatiques reprennent après les lignes copiées.
        haut = c.scalar(select(func.max(SyncFile.id)))
        f = SyncFile(kind="ticket", objet_id=None)
        c.add(f)
        c.commit()
        assert f.id == haut + 1
        audit.record(c, "test", "essai", None, None, None, {})
        c.commit()
        assert audit.verify_chain(c) == (True, None)
    finally:
        c.close()


def test_refuse_une_cible_non_vide(source, cible):
    copie_base.copier(source, cible)
    with pytest.raises(copie_base.CopieError, match="pas vide"):
        copie_base.copier(source, cible)


def test_refuse_des_niveaux_de_migration_differents(source, cible, monkeypatch):
    _alembic(monkeypatch, cible, "downgrade", "-1")
    with pytest.raises(copie_base.CopieError, match="Niveaux de migration différents"):
        copie_base.copier(source, cible)


def test_refuse_une_base_non_migree(settings, cible):
    with pytest.raises(copie_base.CopieError, match="migrées"):
        copie_base.copier(settings.database_url, cible)


def test_commande_copier_base(source, cible, monkeypatch, capsys):
    monkeypatch.setenv("KERYX_DATABASE_URL", cible)
    monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("KERYX_AUTO_CREATE_SCHEMA", "false")
    assert cli_main(["copier-base", source]) == 0
    assert "journal d'audit vérifié" in capsys.readouterr().out
    c = _session(cible)
    try:
        assert c.scalars(select(AuditEntry.action).order_by(AuditEntry.seq.desc())).first() == "base.copie"
        assert audit.verify_chain(c) == (True, None)
    finally:
        c.close()
    assert cli_main(["copier-base", source]) == 2                  # deuxième passage : cible non vide, refus


def test_base_injoignable_message_clair_sans_mot_de_passe(cible, monkeypatch, capsys):
    """Une base injoignable ou une URL invalide donne un message, pas une trace Python, et jamais l'URL (mot de passe)."""
    url = "postgresql+psycopg://keryx:motdepasse-secret@127.0.0.1:1/keryx"
    with pytest.raises(copie_base.CopieError, match="joignables"):
        copie_base.copier(url, cible)
    with pytest.raises(copie_base.CopieError, match="source invalide"):
        copie_base.copier("pas-une-url://", cible)
    monkeypatch.setenv("KERYX_DATABASE_URL", cible)
    monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("KERYX_AUTO_CREATE_SCHEMA", "false")
    assert cli_main(["copier-base", url]) == 2
    err = capsys.readouterr().err
    assert "joignables" in err and "motdepasse-secret" not in err
