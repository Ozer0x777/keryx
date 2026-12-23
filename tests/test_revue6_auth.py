"""Correctifs de la revue de la 0.19.0 : connexion, second facteur et authentification unique.

M9 : un inconnu ne peut plus empêcher un compte de se connecter, sans que la devinette du mot de passe soit rouverte ;
F1 : le plafond d'essais du second facteur tient sous des requêtes simultanées ; F2 : les déconnexions annoncées par le
fournisseur d'identité ne sont plus limitées ; F3 : le mot de passe actuel ne se devine plus sans limite depuis une
session ouverte ; F20 : délier le SSO d'un compte ferme ses sessions SSO.
[OWASP ASVS 5.0.0 6.1.1, 6.3.1, 7.4, 15.4 ; OpenID Connect Back-Channel Logout 1.0]
"""
import json
import os
import threading

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import keryx.routes_oidc as routes_oidc
from keryx.api import create_app
from keryx.debit import DbRateLimiter, RateLimiter
from keryx.models import AuditEntry, Session, User

from .conftest import PASSWORD, login
from .test_oidc import CLIENT, ISSUER, OTHER, FakeIdp, begin, logout_token

postgresql = pytest.mark.skipif(not os.environ.get("KERYX_TEST_PG_URL"), reason="PostgreSQL requis (KERYX_TEST_PG_URL)")
FAUX = "x" * 12


def _essai(app, adresse: str, identifiant: str, mot_de_passe: str) -> int:
    c = TestClient(app, client=(adresse, 4444))
    return c.post("/api/v1/auth/login", json={"username": identifiant, "password": mot_de_passe}).status_code


# ---------------------------------------------------------------------------------------------- M9
def test_m9_un_inconnu_n_empeche_plus_le_titulaire_de_se_connecter(app, db, world):
    """Dix mots de passe faux sur « admin » depuis une adresse : le titulaire, d'une autre adresse, entre."""
    assert app.state.settings.login_user_limit == 10
    assert [_essai(app, "203.0.113.9", "admin", FAUX) for _ in range(10)] == [401] * 10
    assert _essai(app, "198.51.100.7", "admin", PASSWORD) == 200


def test_m9_la_devinette_reste_limitee_par_adresse_sans_oracle(app, db, world):
    """Depuis l'adresse qui a épuisé ses essais, la réponse est 429 avant toute vérification : même le bon mot de
    passe la reçoit, la limite ne dit donc rien du mot de passe. Les essais réussis ne consomment rien."""
    assert [_essai(app, "198.51.100.7", "manager", PASSWORD) for _ in range(12)] == [200] * 12
    assert [_essai(app, "203.0.113.9", "admin", FAUX) for _ in range(10)] == [401] * 10
    assert _essai(app, "203.0.113.9", "admin", FAUX) == 429
    assert _essai(app, "203.0.113.9", "admin", PASSWORD) == 429
    assert _essai(app, "203.0.113.9", "ADMIN", PASSWORD) == 429               # même compteur quelle que soit la casse
    assert _essai(app, "203.0.113.9", "manager", PASSWORD) == 200             # un autre compte n'est pas touché
    echecs = db.scalars(select(AuditEntry).where(AuditEntry.action == "auth.login_failed")).all()
    assert len(echecs) == 10                                                  # rien n'est vérifié au-delà de la limite


def test_m9_essais_repartis_sur_beaucoup_d_adresses_un_seul_par_adresse(app, db, world):
    """Plafond par identifiant, toutes adresses confondues (dix fois la limite) : une fois atteint, une adresse est
    refusée dès son premier échec. Une adresse sans échec garde un essai : le titulaire entre toujours."""
    for i in range(10):
        assert [_essai(app, f"203.0.113.{i + 1}", "admin", FAUX) for _ in range(10)] == [401] * 10
    assert _essai(app, "203.0.113.200", "admin", FAUX) == 401                 # adresse neuve : un essai
    assert _essai(app, "203.0.113.200", "admin", FAUX) == 429                 # puis plus rien dans la fenêtre
    assert _essai(app, "203.0.113.200", "admin", PASSWORD) == 429
    assert _essai(app, "198.51.100.7", "admin", PASSWORD) == 200              # le titulaire, d'une adresse sans échec


@pytest.mark.parametrize("partage", [False, True])
def test_m9_compte_des_seuls_echecs_par_les_deux_limiteurs(app, partage):
    limiteur = DbRateLimiter(app.state.SessionLocal, "essai", 3, 300) if partage else RateLimiter(3, 300)
    assert limiteur.compte("k") == 0 and not limiteur.atteint("k")
    for _ in range(3):
        limiteur.noter("k")
    assert limiteur.compte("k") == 3 and limiteur.atteint("k") and not limiteur.allow("k")
    assert limiteur.compte("autre") == 0 and limiteur.allow("autre")


# ---------------------------------------------------------------------------------------------- F1
@postgresql
def test_f1_essais_simultanes_du_code_totp_bornes_par_le_plafond(app, db, world):
    """30 codes faux envoyés en même temps sur une session « mot de passe validé » : 5 sont comparés au secret (le
    plafond), le compte est verrouillé une seule fois."""
    assert app.state.settings.max_failed_logins == 5
    c = TestClient(app)
    assert c.post("/api/v1/auth/login", json={"username": "analyst_acme", "password": PASSWORD}).status_code == 200
    cookie = c.cookies.get("keryx_session")
    n = 30
    barriere, statuts = threading.Barrier(n), []

    def essai(i):
        cl = TestClient(app, cookies={"keryx_session": cookie})
        barriere.wait()
        statuts.append(cl.post("/api/v1/auth/totp", json={"code": f"{i:06d}"}).status_code)
    fils = [threading.Thread(target=essai, args=(i,)) for i in range(n)]
    [f.start() for f in fils]
    [f.join() for f in fils]
    db.rollback()
    compares = db.scalars(select(AuditEntry).where(AuditEntry.action == "auth.totp_failed")).all()
    verrous = db.scalars(select(AuditEntry).where(AuditEntry.action == "auth.account_locked")).all()
    assert len(compares) == 5 and len(verrous) == 1, sorted(statuts)
    assert set(statuts) <= {401, 429} and 200 not in statuts


@postgresql
def test_f1_limite_en_base_exacte_sous_des_requetes_simultanees(app):
    limiteur = DbRateLimiter(app.state.SessionLocal, "essai", 5, 300)
    n = 24
    barriere, admis = threading.Barrier(n), []

    def essai():
        barriere.wait()
        admis.append(limiteur.allow("cle"))
    fils = [threading.Thread(target=essai) for _ in range(n)]
    [f.start() for f in fils]
    [f.join() for f in fils]
    assert admis.count(True) == 5


# ---------------------------------------------------------------------------------------------- F2
@pytest.fixture
def sso(settings, db, world, monkeypatch):
    monkeypatch.setattr(routes_oidc, "Discovery", FakeIdp)
    FakeIdp.claims, FakeIdp.exchanged = {}, []
    settings.oidc_providers = json.dumps([{"name": "soc", "label": "Compte SOC", "issuer": ISSUER, "client_id": CLIENT}])
    app = create_app(settings)
    world["users"]["analyst_acme"].email = "analyst@acme.example"
    db.commit()
    return app


def _session_sso(sso, sid="sid-1"):
    FakeIdp.claims = {"sid": sid}
    c = TestClient(sso)
    q = begin(c)
    c.get("/api/v1/auth/oidc/soc/callback", params={"code": "c", "state": q["state"][0]}, follow_redirects=False)
    assert c.get("/api/v1/me").status_code == 200
    return c


def test_f2_deconnexions_du_fournisseur_non_limitees(sso, db, world):
    """Le fournisseur annonce toutes ses déconnexions depuis une seule adresse et ne réessaie pas : la 31e annonce
    valide en 5 minutes est traitée comme les autres."""
    assert sso.state.settings.login_ip_limit == 30
    c = _session_sso(sso)
    idp = TestClient(sso, client=("10.9.9.9", 1111))
    for i in range(40):
        assert idp.post("/api/v1/auth/oidc/soc/backchannel-logout",
                        data={"logout_token": logout_token(sid=f"autre-{i}", sub=None)}).status_code == 200
    assert idp.post("/api/v1/auth/oidc/soc/backchannel-logout", data={"logout_token": logout_token()}).status_code == 200
    assert c.get("/api/v1/me").status_code == 401                             # la session visée est fermée


def test_f2_jetons_refuses_toujours_limites_par_adresse(sso, db, world):
    """Les jetons refusés (signature d'une autre clé) restent limités à 30 en 5 minutes par adresse, sans gêner le
    fournisseur, qui appelle d'une autre adresse."""
    c = _session_sso(sso)
    intrus = TestClient(sso, client=("203.0.113.9", 2222))
    faux = [intrus.post("/api/v1/auth/oidc/soc/backchannel-logout",
                        data={"logout_token": logout_token(key=OTHER)}).status_code for _ in range(32)]
    assert faux == [400] * 30 + [429] * 2
    refus = db.scalars(select(AuditEntry).where(AuditEntry.action == "auth.sso_backchannel_refused")).all()
    assert len(refus) == 30
    assert c.get("/api/v1/me").status_code == 200
    idp = TestClient(sso, client=("10.9.9.9", 1111))
    assert idp.post("/api/v1/auth/oidc/soc/backchannel-logout", data={"logout_token": logout_token()}).status_code == 200
    assert c.get("/api/v1/me").status_code == 401


# ---------------------------------------------------------------------------------------------- F3
@pytest.mark.parametrize("route, corps", [
    ("/api/v1/me/password", lambda mdp: {"current": mdp, "new": "Nouveau-mot-de-passe-42!"}),
    ("/api/v1/me/recovery-codes", lambda mdp: {"password": mdp}),
])
def test_f3_mot_de_passe_actuel_limite_depuis_une_session(app, db, world, route, corps):
    """Session ouverte (poste laissé ouvert, cookie volé) : dix mots de passe actuels faux en 5 minutes, puis 429,
    même pour le bon. Chaque échec est journalisé, la session reste ouverte."""
    c = login(app, db, "manager")
    codes = [c.post(route, json=corps(f"faux-mot-de-passe-{i}")).status_code for i in range(14)]
    assert codes == [403] * 10 + [429] * 4
    assert c.post(route, json=corps(PASSWORD)).status_code == 429
    autre = "/api/v1/me/recovery-codes" if route.endswith("password") else "/api/v1/me/password"
    assert c.post(autre, json={"password": PASSWORD, "current": PASSWORD, "new": "Nouveau-mot-de-passe-42!"}).status_code == 429
    action = "auth.password_change_failed" if route.endswith("password") else "auth.recovery_codes_failed"
    assert len(db.scalars(select(AuditEntry).where(AuditEntry.action == action)).all()) == 10
    assert c.get("/api/v1/me").status_code == 200
    # Un autre compte n'est pas touché, et le bon mot de passe passe toujours sous la limite.
    a = login(app, db, "analyst_acme")
    assert a.post(route, json=corps("faux-mot-de-passe")).status_code == 403
    assert a.post(route, json=corps(PASSWORD)).status_code == 200


# ---------------------------------------------------------------------------------------------- F20
def test_f20_delier_le_sso_ferme_les_sessions_ouvertes_par_ce_lien(sso, db, world):
    c = _session_sso(sso)                                                     # analyst_acme, par le fournisseur
    local = login(sso, db, "analyst_acme")                                    # le même compte, mot de passe et TOTP
    adm = login(sso, db, "admin")
    assert adm.post("/api/v1/admin/users/analyst_acme/unlink-sso").status_code == 200
    assert c.get("/api/v1/me").status_code == 401                             # session SSO fermée
    assert local.get("/api/v1/me").status_code == 200                         # session locale gardée
    db.expire_all()
    u = db.scalars(select(User).where(User.username == "analyst_acme")).one()
    assert u.oidc_sub is None
    assert db.scalars(select(Session).where(Session.user_id == u.id, Session.sso_provider.is_not(None))).all() == []
    e = db.scalars(select(AuditEntry).where(AuditEntry.action == "user.sso_unlinked")).one()
    assert e.details == {"sessions_fermees": 1}
