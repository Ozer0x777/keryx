"""Modes de déploiement (ADR-0027, étape 5) : tout-en-un (défaut), console, portail.
[PDIS IV.3.8.b, c zones de confiance ; IV.3.13.e, f le client n'accède qu'au nécessaire ; IV.3.9.d annuaires séparés ;
guide ANSSI-PA-022 v3.0 R56 aucun compte d'administration sur le système d'échange]"""
import dataclasses
import re

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from keryx import modes
from keryx.api import create_app
from keryx.config import Settings

from .conftest import PASSWORD, ALERT_SSH_BRUTEFORCE, ingest, login, next_code


def routes(app):
    for r in app.routes:
        if isinstance(r, APIRoute) and r.path.startswith(("/api/", "/healthz", "/readyz")):
            for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
                yield m, r.path


def fill(path):
    return re.sub(r"\{[^}]+\}", "x", path)


def test_le_mode_par_defaut_est_le_tout_en_un(monkeypatch):
    monkeypatch.delenv("KERYX_MODE", raising=False)
    monkeypatch.delenv("KERYX_PORTAIL_CLIENT", raising=False)
    s = Settings()
    assert s.mode == "tout-en-un" and s.portail_client is None


@pytest.mark.parametrize("mode,client", [("inconnu", None), ("portail", None), ("console", "ACME"),
                                         ("tout-en-un", "ACME")])
def test_configuration_incoherente_refusee(settings, mode, client):
    with pytest.raises(RuntimeError):
        create_app(dataclasses.replace(settings, mode=mode, portail_client=client))


def test_chaque_route_du_portail_existe():
    """La liste du portail ne désigne que des routes réelles (une faute de frappe ouvrirait ou fermerait à tort)."""
    app = create_app(Settings(database_url="sqlite://", auto_create_schema=True, secret_key=__import__(
        "keryx.security", fromlist=["x"]).new_secret_key(), wazuh_agents_poll_s=0, astreinte_tick_s=0))
    reelles = [(m, fill(p)) for m, p in routes(app)]
    for methods, rx in modes._PORTAIL_RE:
        for m in methods:
            assert any(mm == m and rx.match(p) for mm, p in reelles), (m, rx.pattern)


@pytest.fixture
def portail_app(settings):
    return create_app(dataclasses.replace(settings, mode="portail", portail_client="ACME", smtp_host="smtp.exemple",
                                          astreinte_tick_s=60, oidc_providers='[{"name":"x"}]'))


def test_portail_n_expose_que_les_routes_du_client(portail_app, db, world):
    c = TestClient(portail_app)
    ouvertes, fermees = [], []
    for method, path in routes(portail_app):
        r = c.request(method, fill(path), json={} if method != "GET" else None)
        (ouvertes if r.status_code != 404 or modes.route_du_portail(method, fill(path)) else fermees).append(
            (method, path, r.status_code))
    # Toute route hors de la liste répond 404, sans authentification préalable ni validation du corps.
    for method, path, status in ouvertes:
        assert modes.route_du_portail(method, fill(path)), (method, path, status)
    for prefixe in ("/api/v1/admin/", "/api/v1/ingest/", "/api/v1/audit/", "/api/v1/politique", "/api/v1/dashboard",
                    "/api/v1/registre"):
        assert any(p.startswith(prefixe) for _m, p, _s in fermees), prefixe
    assert c.get("/api/openapi.json").status_code == 404
    assert c.post("/api/v1/ingest/wazuh", json={}).status_code == 404
    assert c.get("/api/v1/admin/users").headers["X-Frame-Options"] == "DENY"   # en-têtes de sécurité sur les refus


def test_portail_n_ouvre_de_session_qu_au_role_client(portail_app, db, world):
    for username in ("admin", "manager", "analyst_acme"):
        r = TestClient(portail_app).post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
        assert r.status_code == 401, username        # même réponse qu'un mauvais mot de passe
    c = login(portail_app, db, "client_acme")
    assert c.get("/api/v1/me").json()["role"] == "client"


def test_portail_sans_courriel_ni_sso_ni_taches_de_fond(portail_app):
    s = portail_app.state.settings
    assert s.smtp_host is None and s.astreinte_tick_s == 0 and s.wazuh_agents_poll_s == 0
    assert not s.virustotal_enabled and s.oidc_providers is None
    assert TestClient(portail_app).get("/api/v1/auth/providers").json()["items"] == []


@pytest.fixture
def console_app(settings):
    return create_app(dataclasses.replace(settings, mode="console"))


def test_console_refuse_le_role_client(console_app, db, world):
    r = TestClient(console_app).post("/api/v1/auth/login", json={"username": "client_acme", "password": PASSWORD})
    assert r.status_code == 401
    a = login(console_app, db, "analyst_acme")
    assert a.get("/api/v1/tickets").status_code == 200


def test_console_ferme_une_session_client_ouverte_avant_le_changement_de_mode(app, console_app, db, world):
    """Une session ouverte en tout-en-un (même base) ne sert plus une fois l'instance passée en console."""
    c = login(app, db, "client_acme")
    cookies = dict(c.cookies)
    cc = TestClient(console_app, cookies=cookies)
    assert cc.get("/api/v1/tickets").status_code == 401


def test_console_garde_toutes_les_routes_d_equipe(console_app, app, db, world, alert):
    assert {p for _m, p in routes(console_app)} == {p for _m, p in routes(app)}
    ingest(console_app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    m = login(console_app, db, "manager")
    assert m.get("/api/v1/tickets/ACME-1").status_code == 200


def test_ouverture_de_session_refusee_apres_le_mot_de_passe(console_app, db, world):
    """Contrôle central (SSO, clé de sécurité) : open_session refuse un rôle non admis et le journalise."""
    from sqlalchemy import select

    from keryx.models import AuditEntry
    c = TestClient(console_app)
    # Le mot de passe d'un client est refusé dès la première étape : aucune session intermédiaire n'existe.
    assert c.post("/api/v1/auth/login", json={"username": "client_acme", "password": PASSWORD}).status_code == 401
    assert c.post("/api/v1/auth/totp", json={"code": next_code(console_app, db, "client_acme")}).status_code == 401
    db.expire_all()
    actions = [e.action for e in db.scalars(select(AuditEntry).order_by(AuditEntry.seq))]
    assert "auth.login_failed" in actions
