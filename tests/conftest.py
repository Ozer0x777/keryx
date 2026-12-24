import contextlib
import copy
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient

from keryx import portee, security
from keryx.api import create_app
from keryx.config import Settings
from keryx.db import make_engine, make_session_factory
from keryx.models import ApiKey, MitreMapping, Tenant, User

PASSWORD = "correct-horse-battery-staple"

# Alertes Wazuh simulées (structure des alertes JSON Wazuh 4.x).
ALERT_SSH_BRUTEFORCE = {
    "timestamp": "2026-11-20T14:41:02.118+0000",
    "id": "1732113662.4417203",
    "rule": {
        "id": "5712", "level": 10,
        "description": "sshd: brute force trying to get access to the system. Authentication failed.",
        "groups": ["syslog", "sshd", "authentication_failures"],
        "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]},
        "pci_dss": ["11.4", "10.2.4"], "gdpr": ["IV_35.7.d", "IV_32.2"],
    },
    "agent": {"id": "003", "name": "srv-web-01", "ip": "10.20.1.15", "labels": {"importance": "sensible"}},
    "manager": {"name": "wazuh-manager-01"},
    "decoder": {"name": "sshd"},
    "data": {"srcip": "185.220.101.4", "srcuser": "root"},
    "location": "/var/log/auth.log",
    "full_log": "Nov 20 14:41:02 srv-web-01 sshd[2211]: Failed password for root from 185.220.101.4 port 51344 ssh2",
}

ALERT_NO_MITRE = {
    "timestamp": "2026-11-20T15:00:00.000+0000",
    "id": "1732114800.1",
    "rule": {"id": "100200", "level": 8, "description": "Custom: repeated authentication failures",
             "groups": ["custom", "authentication_failures"]},
    "agent": {"id": "004", "name": "pc-rh-03"},
}

ALERT_LOW = {
    "timestamp": "2026-11-20T15:01:00.000+0000",
    "id": "1732114860.2",
    "rule": {"id": "5710", "level": 5, "description": "sshd: Attempt to login using a non-existent user"},
    "agent": {"id": "003", "name": "srv-web-01"},
}

ALERT_XSS = {
    "timestamp": "2026-11-20T15:02:00.000+0000",
    "id": "1732114920.3",
    "rule": {"id": "31151", "level": 10, "description": "<script>alert(1)</script> web attack",
             "groups": ["web"]},
    "agent": {"id": "009", "name": "<img src=x onerror=alert(1)>"},
    "full_log": "GET /?q=<script>alert(document.cookie)</script> HTTP/1.1",
}

ALERT_CRITICAL = {
    "timestamp": "2026-11-20T13:58:00.000+0000",
    "id": "1732111080.9",
    "rule": {"id": "100900", "level": 15, "description": "Correlated exfiltration to external IP",
             "groups": ["exfiltration"],
             "mitre": {"id": ["T1048"], "tactic": ["Exfiltration"],
                       "technique": ["Exfiltration Over Alternative Protocol"]}},
    "agent": {"id": "021", "name": "srv-files-02", "labels": {"importance": "vital"}},
}


@pytest.fixture
def alert():
    return lambda a: copy.deepcopy(a)


SECRET_KEY = security.new_secret_key()


# Rôles PostgreSQL de la suite (ADR-0045), créés une fois dans le serveur de test par le rôle de KERYX_TEST_PG_URL
# (superutilisateur). Aucun des deux n'est superutilisateur : la Row-Level Security s'applique donc à toute la suite.
# - propriétaire : possède les bases et les tables, mène les migrations ; il crée le rôle applicatif (CREATEROLE) ;
# - applicatif : celui de l'API dans les tests, créé par `keryx.roles_pg.preparer` comme dans le kit Docker.
PG_PROPRIETAIRE, PG_APPLICATION, PG_MOT_DE_PASSE = "keryx_test_proprio", "keryx_test_app", "keryx-test"
_PG_MODELE: dict = {}


def _pg_admin():
    from sqlalchemy.engine import make_url
    admin = make_url(os.environ["KERYX_TEST_PG_URL"])
    return admin, admin.set(drivername="postgresql").render_as_string(hide_password=False)


def _pg_url(base: str, role: str) -> str:
    admin, _ = _pg_admin()
    return admin.set(database=base, username=role, password=PG_MOT_DE_PASSE).render_as_string(hide_password=False)


def _pg_creer(name: str, modele: str | None = None):
    import psycopg
    _, dsn = _pg_admin()
    with psycopg.connect(dsn, autocommit=True) as c:
        if not c.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (PG_PROPRIETAIRE,)).fetchone():
            c.execute(f"CREATE ROLE {PG_PROPRIETAIRE} LOGIN NOSUPERUSER NOBYPASSRLS CREATEROLE "
                      f"PASSWORD '{PG_MOT_DE_PASSE}'")
        c.execute(f'CREATE DATABASE "{name}" OWNER {PG_PROPRIETAIRE}' + (f' TEMPLATE "{modele}"' if modele else ""))

    def drop():
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    return drop


def _pg_database():
    """Base PostgreSQL jetable et vide pour un test (si KERYX_TEST_PG_URL est défini, ex.
    postgresql+psycopg://u:p@h/postgres). L'URL rendue est celle du rôle propriétaire, sans droit de
    superutilisateur : installation à un seul rôle, où les politiques forcées s'appliquent au propriétaire."""
    import uuid
    name = "keryx_t_" + uuid.uuid4().hex[:12]
    drop = _pg_creer(name)
    return _pg_url(name, PG_PROPRIETAIRE), drop


def _pg_modele() -> str:
    """Base modèle de la suite, construite une fois : schéma créé d'après les modèles par le rôle propriétaire,
    Row-Level Security posée (keryx/rls.py), rôle applicatif préparé et doté de ses droits (keryx/roles_pg.py)."""
    if "nom" not in _PG_MODELE:
        from keryx import models, rls, roles_pg  # noqa: F401
        from keryx.db import Base
        name = f"keryx_modele_{os.getpid()}"
        drop = _pg_creer(name)
        engine = make_engine(_pg_url(name, PG_PROPRIETAIRE))
        with engine.begin() as c:
            Base.metadata.create_all(c)
            rls.appliquer(c)
        engine.dispose()
        bilan = roles_pg.preparer(_pg_url(name, PG_PROPRIETAIRE), _pg_url(name, PG_APPLICATION))
        assert bilan["defauts"] == [], bilan
        _PG_MODELE.update(nom=name, drop=drop)
    return _PG_MODELE["nom"]


def _pg_base_a_roles():
    """Base PostgreSQL jetable à rôles séparés, copie de la base modèle : rend l'URL du rôle applicatif (celle de
    l'application), l'URL du rôle propriétaire (migrations) et la fonction qui supprime la base."""
    import uuid
    name = "keryx_t_" + uuid.uuid4().hex[:12]
    drop = _pg_creer(name, _pg_modele())
    return _pg_url(name, PG_APPLICATION), _pg_url(name, PG_PROPRIETAIRE), drop


def pytest_sessionfinish(session, exitstatus):
    if "drop" in _PG_MODELE:
        import gc
        gc.collect()
        _PG_MODELE.pop("drop")()


@pytest.fixture
def settings(tmp_path):
    drop, proprietaire = None, None
    url = f"sqlite:///{tmp_path}/test.db"
    if os.environ.get("KERYX_TEST_PG_URL"):
        # Rôles séparés : l'application des tests se connecte avec le rôle applicatif, soumis à la Row-Level Security.
        url, proprietaire, drop = _pg_base_a_roles()
    yield Settings(database_url=url, database_url_migrations=proprietaire, cookie_secure=False, auto_create_schema=True, public_url="https://keryx.local",
                   secret_key=SECRET_KEY, attachments_dir=str(tmp_path / "pj"), smtp_host=None,
                   clamav_host=None, web_dist=str(tmp_path / "no_web"), wazuh_agents_poll_s=0, wazuh5_poll_s=0, rattrapage_poll_s=0, astreinte_tick_s=0,
                   notify_retry_interval_s=0,
                   reglages_seuil_s=0, audit_controle_s=0,
                   # Tâches de fond dans l'API, quel que soit le mode : les essais du mode worker le demandent eux-mêmes.
                   taches="api")
    if drop:
        import gc
        gc.collect()  # libère les moteurs avant de supprimer la base
        drop()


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


@pytest.fixture
def app(settings):
    return create_app(settings)


def session_de_test(fabrique):
    """Session ouverte par un test pour semer ou relire des données : elle s'annonce en portée système, comme une
    commande en ligne (keryx/portee.py). Les sessions des requêtes, elles, portent la portée du compte."""
    return portee.session_systeme(fabrique, "jeu de données et relectures des tests")


@contextlib.contextmanager
def journal_modifiable(settings, db):
    """Session qui peut modifier ou supprimer des entrées du journal d'audit, pour simuler une falsification.

    Sous PostgreSQL, le rôle applicatif n'en a pas le droit et un déclencheur le refuse à tous (revue de la 0.19.0,
    constat M3) : la falsification est faite par le rôle propriétaire, déclencheur désactivé le temps de la
    transaction, comme le ferait qui détient ce rôle. Sous SQLite : la session du test."""
    if not settings.database_url.startswith("postgresql"):
        yield db
        db.commit()
        return
    from sqlalchemy import text
    db.rollback()
    engine = make_engine(settings.database_url_migrations or settings.database_url, immediate=False)
    s = session_de_test(make_session_factory(engine))
    try:
        s.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        yield s
        s.flush()
        s.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))
        s.commit()
    finally:
        s.close()
        engine.dispose()
        db.expire_all()


@pytest.fixture
def db(app, settings):
    # Session de test en BEGIN différé : ses lectures ne bloquent pas l'application.
    s = session_de_test(make_session_factory(make_engine(settings.database_url, immediate=False)))
    yield s
    s.close()


@pytest.fixture
def world(app, db):
    """Deux clients, des utilisateurs de chaque rôle, une clé d'ingestion par client."""
    acme = Tenant(key="ACME", name="ACME Industrie")
    delta = Tenant(key="DELTA", name="Transports Delta")
    db.add_all([acme, delta]); db.flush()
    pw = security.hash_password(PASSWORD)
    users = {}
    for username, role, tenants in [
        ("admin", "admin", []),
        ("manager", "manager", [acme, delta]),
        ("analyst_acme", "analyst", [acme]),
        ("analyst_delta", "analyst", [delta]),
        ("client_acme", "client", [acme]),
        ("client_delta", "client", [delta]),
    ]:
        u = User(username=username, display_name=username, role=role, password_hash=pw,
                 totp_secret="", recovery_codes=[], tenants=tenants)
        db.add(u); db.flush()
        u.totp_secret = app.state.box.encrypt(security.new_totp_secret(), f"totp:{u.id}")
        users[username] = u
    keys = {}
    for t in (acme, delta):
        plain, prefix, digest = security.new_api_key()
        db.add(ApiKey(tenant_id=t.id, name=f"wazuh-{t.key.lower()}", prefix=prefix, key_hash=digest))
        keys[t.key] = plain
    db.add(MitreMapping(rule_group="authentication_failures", technique_id="T1110",
                        technique_name="Brute Force", tactic="Credential Access", created_by="test"))
    db.commit()
    return {"tenants": {"ACME": acme, "DELTA": delta}, "users": users, "keys": keys}


def creer_compte(app, db, username: str, role: str, tenants: list) -> User:
    """Compte de plus dans le jeu de `world` (par exemple un manager affecté à un seul client)."""
    u = User(username=username, display_name=username, role=role, password_hash=security.hash_password(PASSWORD),
             totp_secret="", recovery_codes=[], tenants=list(tenants))
    db.add(u); db.flush()
    u.totp_secret = app.state.box.encrypt(security.new_totp_secret(), f"totp:{u.id}")
    db.commit()
    return u


def totp_secret(app, user) -> str:
    return app.state.box.decrypt(user.totp_secret, f"totp:{user.id}")


def next_code(app, db, username: str) -> str:
    """Code TOTP valide et jamais utilisé : pas courant, ou suivant s'il a déjà servi (fenêtre ±1)."""
    user = db.query(User).filter_by(username=username).one()
    db.refresh(user)
    step = int(time.time()) // 30
    if user.last_totp_step is not None and user.last_totp_step >= step:
        step = user.last_totp_step + 1
    code = pyotp.TOTP(totp_secret(app, user)).at(step * 30)
    db.rollback()  # libère la transaction de lecture (SQLite : BEGIN IMMEDIATE)
    return code


def login(app, db, username: str) -> TestClient:
    """Connexion complète (mot de passe + TOTP). Renvoie un client avec l'en-tête CSRF prêt."""
    c = TestClient(app)
    r = c.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200, r.text
    r = c.post("/api/v1/auth/totp", json={"code": next_code(app, db, username)})
    assert r.status_code == 200, r.text
    c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return c


def ingest(app, key: str, payload: dict):
    return TestClient(app).post("/api/v1/ingest/wazuh", json=payload, headers={"Authorization": f"Bearer {key}"})
