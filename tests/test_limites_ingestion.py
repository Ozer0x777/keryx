"""Débit d'ingestion par client : limite, part réservée, limitation qui dure. [ADR-0048, lot 7 ; RFC 6585 ; PDIS IV.3.8.g]"""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from keryx import astreinte, limites
from keryx.ids import utcnow
from keryx.models import AuditEntry, Notification, Tenant

from .conftest import ALERT_CRITICAL, ALERT_SSH_BRUTEFORCE, ingest, login
from .test_astreinte import _factory
from .test_rafales import _astreinte

BATTEMENT = {"timestamp": "2026-12-31T10:00:00.000+0000", "id": "b", "rule": {"id": "100999", "level": 3, "description": "b",
             "groups": ["keryx_battement"]}, "agent": {"id": "000", "name": "wazuh-manager-01"}}


@pytest.fixture
def etroit(settings):
    """Avant la construction de l'application : les limites sont lues à ce moment."""
    settings.ingest_client_limit, settings.ingest_reserve = 3, 2
    return settings


def _acme(db):
    db.rollback()
    return db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()


def test_limite_par_client_et_part_reservee(etroit, app, db, world, alert):
    acme, delta = world["keys"]["ACME"], world["keys"]["DELTA"]
    codes = [ingest(app, acme, {**alert(ALERT_SSH_BRUTEFORCE), "id": f"n{i}"}).status_code for i in range(4)]
    assert codes == [201, 200, 200, 429]
    r = ingest(app, acme, {**alert(ALERT_SSH_BRUTEFORCE), "id": "n9"})
    assert r.status_code == 429 and r.headers["Retry-After"] == "30" and "ce client" in r.json()["detail"]
    # Part réservée : Critique et battement passent encore, jusqu'à sa propre borne
    assert ingest(app, acme, alert(ALERT_CRITICAL)).status_code == 201
    assert ingest(app, acme, BATTEMENT).json() == {"status": "battement"}
    assert ingest(app, acme, {**alert(ALERT_CRITICAL), "id": "c2"}).status_code == 429
    # Un autre client n'est pas touché
    assert ingest(app, delta, alert(ALERT_SSH_BRUTEFORCE)).status_code == 201
    assert _acme(db).limitation_at is not None


def test_toutes_les_cles_du_client_partagent_la_limite(etroit, app, db, world, alert):
    r = login(app, db, "admin").post("/api/v1/admin/api-keys", json={"client": "ACME", "name": "second-manager"})
    cles = [world["keys"]["ACME"], r.json()["key"]]
    codes = [ingest(app, cles[i % 2], {**alert(ALERT_SSH_BRUTEFORCE), "id": f"k{i}"}).status_code for i in range(4)]
    assert codes[:3] == [201, 200, 200] and codes[3] == 429


def test_corps_illisible_compte_et_criticite_imposee_par_le_manager(etroit, app, db, world, alert):
    cle = world["keys"]["ACME"]
    t = _acme(db)
    t.criticite_regles = {"5712": "Critique"}
    db.commit()
    tete = {"Authorization": f"Bearer {cle}", "Content-Type": "application/json"}
    c = TestClient(app, base_url="https://testserver")
    assert [c.post("/api/v1/ingest/wazuh", content=b"{", headers=tete).status_code for _ in range(4)] == [400, 400, 400, 429]
    rid = alert(ALERT_SSH_BRUTEFORCE)["rule"]["id"]
    assert limites.prioritaire(etroit, t, alert(ALERT_SSH_BRUTEFORCE)) is (rid == "5712")


def test_limite_reglee_par_l_admin(app, db, world, settings):
    adm = login(app, db, "admin")
    url = "/api/v1/admin/clients/ACME"
    for valeur in (10, settings.ingest_client_limit_max + 1):
        assert adm.patch(url, json={"ingestion_limite": valeur}).status_code == 422
    assert adm.patch(url, json={"ingestion_limite": 1200}).json()["ingestion_limite"] == 1200
    e = db.scalars(select(AuditEntry).where(AuditEntry.action == "client.update").order_by(AuditEntry.seq.desc())).first()
    assert e.details["ingestion_limite"] == {"avant": None, "apres": 1200}
    assert limites.limite(settings, _acme(db)) == 1200
    settings.ingest_client_limit_max = 900                       # plafond abaissé ensuite : il l'emporte
    assert limites.limite(settings, _acme(db)) == 900
    assert login(app, db, "manager").patch(url, json={"ingestion_limite": 100}).status_code == 403


def test_limitation_qui_dure_annoncee_une_fois_par_heure(app, db, world, settings):
    t = _astreinte(db)
    t0 = utcnow() - timedelta(minutes=70)

    def refuser(de, a):
        for i in range(de, a + 1):
            limites.noter_refus(db, t.id, t0 + timedelta(minutes=i))
    refuser(0, 4)
    assert limites.signaler(db, settings, t0 + timedelta(minutes=4)) == []             # moins de cinq minutes
    refuser(5, 6)
    n = limites.signaler(db, settings, t0 + timedelta(minutes=6))
    assert len(n) == 1 and n[0].motif == "limitation" and "ACME" in n[0].content
    assert limites.signaler(db, settings, t0 + timedelta(minutes=6)) == []
    refuser(7, 67)
    assert len(limites.signaler(db, settings, t0 + timedelta(minutes=67))) == 1        # elle dure : rappel
    db.commit()
    assert len(db.scalars(select(AuditEntry).where(AuditEntry.action == "ingestion.limitee")).all()) == 2
    # Finie, puis un nouveau refus isolé : le compte repart de zéro
    limites.noter_refus(db, t.id, t0 + timedelta(minutes=80))
    db.refresh(t)
    assert t.limitation_depuis == t.limitation_at


def test_limitation_due_au_budget_de_l_instance(db, world, settings):
    """Le client est sous sa limite : relever celle-ci ne changerait rien, le message ne le conseille donc pas."""
    t = _astreinte(db)
    t0 = utcnow() - timedelta(minutes=6)
    for i in range(7):
        limites.noter_refus(db, t.id, t0 + timedelta(minutes=i), instance=True)
    [n] = limites.signaler(db, settings, utcnow())
    assert "KERYX_INGEST_INSTANCE_LIMIT" in n.content and str(settings.ingest_instance_limit) in n.content
    assert "limite du client" not in n.content
    db.commit()
    e = db.scalars(select(AuditEntry).where(AuditEntry.action == "ingestion.limitee")).one()
    assert e.details["cause"] == "instance" and e.details["limite"] == settings.ingest_instance_limit
    [vu] = limites.en_cours(settings, [_acme(db)])
    assert vu["instance"] is True and vu["limite"] == settings.ingest_instance_limit


def test_bandeau_reserve_a_l_equipe_du_client(app, db, world):
    t = _acme(db)
    t.limitation_depuis, t.limitation_at = utcnow() - timedelta(minutes=9), utcnow()
    db.commit()
    vu = login(app, db, "analyst_acme").get("/api/v1/rafales").json()["limites"]
    assert [x["client"] for x in vu] == ["ACME"] and vu[0]["limite"] == 600
    assert login(app, db, "analyst_delta").get("/api/v1/rafales").json()["limites"] == []
    assert login(app, db, "client_acme").get("/api/v1/rafales").status_code == 403


def test_message_envoye_par_la_tache_de_fond(app, db, world, settings):
    t = _astreinte(db)
    t.limitation_depuis, t.limitation_at = utcnow() - timedelta(minutes=9), utcnow()
    db.commit()
    astreinte.tick(_factory(app), settings)
    db.rollback()
    assert db.scalars(select(Notification).where(Notification.motif == "limitation")).one().status != "en_attente"
