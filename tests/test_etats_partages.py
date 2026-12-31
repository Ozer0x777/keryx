"""États que deux instances de Keryx doivent partager (ADR-0048, lot 5, section 25) : jetons de déconnexion déjà reçus,
premier report d'une saisie de portail, relevé du parc à la demande, baux à l'heure de la base, écart d'horloge.
[PDIS IV.5.1.e ; OpenID Connect Back-Channel Logout 1.0 ; OWASP ASVS 5.0.0 15.4.1]"""
import os
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from keryx import db as base
from keryx import routes_parc, synchro, taches
from keryx.api import create_app
from keryx.ids import utcnow
from keryx.models import AuditEntry, RepereInstance, Tenant

from .conftest import login, session_de_test
from .test_oidc import FakeIdp, begin, logout_token, sso  # noqa: F401 - fixture
from .test_parc import configure, papp, wapi  # noqa: F401 - fixtures

postgresql = pytest.mark.skipif(not os.environ.get("KERYX_TEST_PG_URL"), reason="PostgreSQL requis (KERYX_TEST_PG_URL)")


# ------------------------------------------------------------------------------------------------ déconnexion annoncée
def test_jeton_de_deconnexion_rejoue_vers_l_autre_instance(sso, settings, db, world):  # noqa: F811
    une, autre = TestClient(sso), TestClient(create_app(settings))
    FakeIdp.claims = {"sid": "sid-1"}

    def connecter():
        c = TestClient(sso)
        q = begin(c)
        c.get("/api/v1/auth/oidc/soc/callback", params={"code": "c", "state": q["state"][0]}, follow_redirects=False)
        assert c.get("/api/v1/me").status_code == 200
        return c

    def annoncer(instance, jeton):
        r = instance.post("/api/v1/auth/oidc/soc/backchannel-logout", data={"logout_token": jeton})
        assert r.status_code == 200 and r.json() == {}

    c, jeton = connecter(), logout_token()
    annoncer(une, jeton)
    assert c.get("/api/v1/me").status_code == 401
    c = connecter()
    annoncer(autre, jeton)                                             # rejeu, reçu par l'autre instance
    assert c.get("/api/v1/me").status_code == 200
    db.rollback()
    [r] = db.scalars(select(RepereInstance)).all()
    assert r.usage == "oidc_jti" and len(r.cle) == 64                  # une empreinte, pas le jeton
    fermetures = select(AuditEntry).where(AuditEntry.action == "auth.sso_backchannel_logout")
    assert len(db.scalars(fermetures).all()) == 1
    # Purge après dix minutes, au jeton suivant.
    db.execute(update(RepereInstance).values(created_at=utcnow() - timedelta(minutes=11)))
    db.commit()
    annoncer(autre, logout_token())
    assert c.get("/api/v1/me").status_code == 401
    db.rollback()
    assert len(db.scalars(select(RepereInstance)).all()) == 1


# ------------------------------------------------------------------------------------------------ saisies d'un portail
def test_report_d_une_saisie_partage_et_garde_au_redemarrage(app, db, world):
    t = world["tenants"]["ACME"].id
    un, deux = session_de_test(app.state.SessionLocal), session_de_test(app.state.SessionLocal)
    assert synchro._a_reessayer(un, t, "s-1") == (True, True)
    un.commit()
    assert synchro._a_reessayer(deux, t, "s-1") == (True, False)       # l'autre worker ne réécrit pas l'audit
    deux.rollback()
    assert synchro._a_reessayer(deux, t, "s-2") == (True, True)
    deux.commit()
    db.execute(update(RepereInstance).where(RepereInstance.cle == f"{t}:s-1").values(created_at=utcnow() - timedelta(hours=25)))
    db.commit()
    assert synchro._a_reessayer(deux, t, "s-1") == (False, False)      # le délai court depuis le premier report
    synchro._oublier_report(deux, t, "s-1")
    deux.commit()
    db.rollback()
    assert [r.cle for r in db.scalars(select(RepereInstance))] == [f"{t}:s-2"]
    un.close()
    deux.close()


# ------------------------------------------------------------------------------------------------ parc
@postgresql
def test_releve_du_parc_un_seul_a_la_fois_entre_instances(papp, db, world, wapi):  # noqa: F811
    configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")
    s = session_de_test(papp.state.SessionLocal)                       # une autre instance relève ce client
    assert base.verrou_essaye(s, routes_parc.VERROU_RELEVE, world["tenants"]["ACME"].id)
    r = a.post("/api/v1/parc/ACME/refresh")
    assert r.status_code == 409 and "en cours" in r.json()["detail"] and wapi.requests == []
    assert routes_parc.poll_all(papp.state.SessionLocal, papp.state.settings, papp.state.box) == 0
    s.rollback()                                                       # rendu avec la transaction
    s.close()
    assert a.post("/api/v1/parc/ACME/refresh").status_code == 200
    db.rollback()
    assert db.scalar(select(Tenant.wazuh_agents_polled_at).where(Tenant.key == "ACME")) is not None


# ------------------------------------------------------------------------------------------------ horloges
@postgresql
def test_une_machine_en_avance_ne_reprend_pas_un_bail_tenu(app, db, monkeypatch):
    fabrique = app.state.SessionLocal
    jeton = taches.prendre(fabrique, "essai", "a", 30)
    assert jeton
    en_avance = utcnow() + timedelta(minutes=10)
    monkeypatch.setattr(taches, "utcnow", lambda: en_avance)
    monkeypatch.setattr(base, "utcnow", lambda: en_avance)
    assert taches.prendre(fabrique, "essai", "b", 30) is None
    assert taches.renouveler(fabrique, "essai", jeton, 30) is True
    s = session_de_test(fabrique)
    assert abs(base.ecart_horloge_ms(s) - 600_000) < 60_000            # l'écart, lui, se voit
    s.close()


def test_ecart_d_horloge_dans_l_etat_du_systeme(app, db, world, settings):
    etat = login(app, db, "admin").get("/api/v1/admin/system").json()
    if settings.database_url.startswith("sqlite"):
        assert etat["horloge_ecart_ms"] is None
    else:
        assert abs(etat["horloge_ecart_ms"]) < 5000
