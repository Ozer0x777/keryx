"""Parc d'agents Wazuh (ADR-0030). Le manager est le faux manager local (tests/fake_wazuh_api.py) et l'indexeur le faux
indexeur : aucun de ces tests ne prouve la compatibilité avec un vrai Wazuh (champs, permissions)."""
import csv
import io
import os
import threading
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select

from keryx import portee, routes_parc
from keryx import wazuh_agents as wa
from keryx.api import create_app
from keryx.ids import utcnow
from keryx.models import AuditEntry, Tenant, WazuhAgent, WazuhAgentEvent

from .conftest import login
from .fake_indexer import FakeIndexer
from .fake_indexer import PASSWORD as IDX_PASSWORD
from .fake_indexer import USER as IDX_USER
from .fake_wazuh_api import NOW as WAZUH_NOW
from .fake_wazuh_api import PASSWORD, USER, FakeWazuhApi


@pytest.fixture
def wapi(tmp_path):
    d = tmp_path / "api"
    d.mkdir()
    fake = FakeWazuhApi(d).start()
    yield fake
    fake.stop()


@pytest.fixture
def papp(settings):
    settings.wazuh_allow_loopback = True
    return create_app(settings)


def configure(app, db, fake, client="ACME", group="acme", **extra):
    adm = login(app, db, "admin")
    r = adm.patch(f"/api/v1/admin/clients/{client}", json={
        "wazuh_api_url": fake.url, "wazuh_api_user": USER, "wazuh_api_password": PASSWORD,
        "wazuh_api_group": group, "wazuh_ca_pem": fake.ca_pem, **extra})
    assert r.status_code == 200, r.text
    return adm


def fresh(db):
    db.rollback()
    db.expire_all()


def by_id(parc):
    return {a["id"]: a for a in parc["agents"]}


def test_reglage_par_l_admin_compte_jamais_relu(papp, db, world, wapi):
    adm = configure(papp, db, wapi)
    c = adm.get("/api/v1/admin/clients").json()["items"]
    acme = next(x for x in c if x["key"] == "ACME")
    assert acme["wazuh_api_credentials_set"] and acme["wazuh_api_group"] == "acme"
    assert PASSWORD not in str(c) and USER not in str(c)
    # Adresse changée sans ressaisir le compte : le compte est effacé (il ne part pas vers un autre serveur)
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_api_url": "https://127.0.0.2:55000"}).status_code == 200
    acme = next(x for x in adm.get("/api/v1/admin/clients").json()["items"] if x["key"] == "ACME")
    assert not acme["wazuh_api_credentials_set"]
    # Adresse refusée (métadonnées), groupe invalide
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_api_url": "https://169.254.169.254/"}).status_code == 422
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_api_group": "a b"}).status_code == 422


def test_manager_partage_exige_un_groupe_par_client(papp, db, world, wapi):
    adm = configure(papp, db, wapi)
    r = adm.patch("/api/v1/admin/clients/DELTA", json={"wazuh_api_url": wapi.url, "wazuh_api_user": USER,
                                                       "wazuh_api_password": PASSWORD, "wazuh_api_group": "acme"})
    assert r.status_code == 422 and "groupe" in r.text
    r = adm.patch("/api/v1/admin/clients/DELTA", json={"wazuh_api_url": wapi.url, "wazuh_api_user": USER,
                                                       "wazuh_api_password": PASSWORD})
    assert r.status_code == 422
    assert adm.patch("/api/v1/admin/clients/DELTA", json={"wazuh_api_url": wapi.url, "wazuh_api_user": USER,
                                                          "wazuh_api_password": PASSWORD, "wazuh_api_group": "delta"}).status_code == 200


def test_releve_etats_versions_et_vue_equipe(papp, db, world, wapi):
    configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")
    r = a.post("/api/v1/parc/ACME/refresh")
    assert r.status_code == 200, r.text and r.json()["agents"] == 6
    p = a.get("/api/v1/parc?client=ACME").json()
    agents = by_id(p)
    assert p["manager_version"] == "4.12.0" and p["configured"] and p["error"] is None
    assert set(agents) == {"001", "002", "003", "004", "005", "006"}          # ni le manager 000, ni l'agent de DELTA
    assert agents["001"]["status"] == "active" and agents["001"]["version_gap"] is None
    assert agents["003"]["version_gap"] == "retard" and agents["002"]["version_gap"] == "tres_ancienne"
    assert agents["002"]["down24"] and not agents["004"]["down24"]               # 50 h contre 2 h
    assert agents["005"]["status"] == "never_connected" and agents["006"]["status"] == "pending"
    assert "node" in agents["001"] and "open_tickets" in agents["001"]
    assert {v["version"]: v["count"] for v in p["versions"]}["4.12.0"] == 3
    # Le dernier contact sert de « déconnecté depuis » à la première observation
    since = agents["002"]["status_since"]
    # comparé à l'heure de référence du faux manager (figée à l'import du module), pas à l'heure courante : la suite
    # sur PostgreSQL peut atteindre ce test plus de cinq minutes après l'import, et le test échouait alors
    ecart = datetime.fromisoformat(since) - (WAZUH_NOW - timedelta(hours=50))
    assert abs(ecart) < timedelta(seconds=2), (since, ecart)
    # Requête émise : jeton, filtre de groupe, champs choisis ; jamais d'écriture vers Wazuh
    assert all(x["method"] in ("GET", "POST") for x in wapi.requests)
    assert all(x["path"].split("?")[0] in ("/security/user/authenticate", "/", "/agents") for x in wapi.requests)
    agents_req = [x for x in wapi.requests if x["path"].startswith("/agents")]
    assert "group=acme" in agents_req[0]["path"] and "select=" in agents_req[0]["path"]
    # Tri croissant encodé : « sort=+id » non encodé vaut « sort= id », refusé par un vrai manager (préprod, 27/11/2026)
    assert all("sort=%2Bid" in x["path"] and "sort=+" not in x["path"] for x in agents_req)


def test_filtre_de_groupe_non_cru_sur_parole(papp, db, world, wapi):
    configure(papp, db, wapi)
    wapi.mode = "leak"                                     # le serveur renvoie aussi les agents de DELTA
    a = login(papp, db, "analyst_acme")
    assert a.post("/api/v1/parc/ACME/refresh").status_code == 200
    assert "007" not in by_id(a.get("/api/v1/parc?client=ACME").json())


def test_historique_changements_et_agent_retire(papp, db, world, wapi, settings):
    configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")
    assert a.post("/api/v1/parc/ACME/refresh").status_code == 200
    for x in wapi.agents:
        if x["id"] == "004":
            x["status"] = "active"                      # reconnecté
    wapi.agents = [x for x in wapi.agents if x["id"] != "005"]      # retiré de Wazuh
    assert a.post("/api/v1/parc/ACME/refresh").status_code == 200
    d = a.get("/api/v1/parc/ACME/agents/004").json()
    assert d["status"] == "active" and [c["status"] for c in d["changes"]][:2] == ["active", "disconnected"]
    assert d["availability_7d"] is not None and abs(sum(s["share"] for s in d["timeline_7d"]) - 1) < 0.01
    # Un seul relevé sans l'agent ne suffit pas (pagination décalée possible) : il faut deux absences consécutives
    assert "005" in by_id(a.get("/api/v1/parc?client=ACME").json())
    from keryx.db import make_engine, make_session_factory
    from keryx.security import SecretBox
    routes_parc.poll_all(make_session_factory(make_engine(settings.database_url)), settings, SecretBox(settings.secret_key))
    assert "005" not in by_id(a.get("/api/v1/parc?client=ACME").json())
    fresh(db)
    assert db.scalars(select(WazuhAgentEvent).where(WazuhAgentEvent.agent_id == "005", WazuhAgentEvent.status == "removed")).first()
    # Un troisième relevé à la demande dans la minute est refusé (protège le manager)
    assert a.post("/api/v1/parc/ACME/refresh").status_code == 429


def test_vue_client_reduite_et_cloisonnement(papp, db, world, wapi):
    configure(papp, db, wapi)
    login(papp, db, "analyst_acme").post("/api/v1/parc/ACME/refresh")
    c = login(papp, db, "client_acme")
    p = c.get("/api/v1/parc").json()
    assert p["client"]["key"] == "ACME" and len(p["agents"]) == 6
    assert "node" not in p["agents"][0] and "open_tickets" not in p["agents"][0]
    assert c.get("/api/v1/parc?client=DELTA").status_code == 404
    assert c.post("/api/v1/parc/ACME/refresh").status_code == 403
    assert c.get("/api/v1/parc/ACME/export.csv").status_code == 403
    d = c.get("/api/v1/parc/ACME/agents/002").json()
    assert "tickets" not in d and "node" not in d
    assert login(papp, db, "client_delta").get("/api/v1/parc?client=ACME").status_code == 404
    assert login(papp, db, "admin").get("/api/v1/parc").status_code == 403
    assert login(papp, db, "analyst_acme").get("/api/v1/parc?client=DELTA").status_code == 404


def test_echec_du_releve_message_equipe_indicateur_client(papp, db, world, wapi):
    configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")
    wapi.mode = "500"
    r = a.post("/api/v1/parc/ACME/refresh")
    assert r.status_code == 502 and "DETAIL-INTERNE" not in r.text
    assert "erreur" in a.get("/api/v1/parc").json()["error"]
    assert login(papp, db, "client_acme").get("/api/v1/parc").json()["error"] is True


def test_mauvais_mot_de_passe_et_redirection(papp, db, world, wapi):
    configure(papp, db, wapi, wazuh_api_password="pas-le-bon-mot-de-passe")
    a = login(papp, db, "analyst_acme")
    r = a.post("/api/v1/parc/ACME/refresh")
    assert r.status_code == 502 and "refuse le compte" in r.json()["detail"]
    fresh(db)
    assert all(PASSWORD not in str(e.details) for e in db.scalars(select(AuditEntry)))


def test_ticket_agent_deconnecte_a_la_main(papp, db, world, wapi):
    configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")
    a.post("/api/v1/parc/ACME/refresh")
    assert a.post("/api/v1/parc/ACME/agents/001/ticket").status_code == 409        # actif
    r = a.post("/api/v1/parc/ACME/agents/002/ticket")
    assert r.status_code == 201 and r.json()["status"] == "created"
    t = a.get(f"/api/v1/tickets/{r.json()['ref']}").json()
    assert t["rule"]["id"] == "keryx-agent-deconnecte" and t["agent"]["id"] == "002"
    assert a.post("/api/v1/parc/ACME/agents/002/ticket").json()["status"] == "duplicate"   # pas de doublon
    assert login(papp, db, "client_acme").post("/api/v1/parc/ACME/agents/002/ticket").status_code == 403


def test_export_csv(papp, db, world, wapi):
    wapi.agents[1]["name"] = "=HYPERLINK(\"http://x\")"
    configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")
    a.post("/api/v1/parc/ACME/refresh")
    r = a.get("/api/v1/parc/ACME/export.csv")
    rows = list(csv.reader(io.StringIO(r.text), delimiter=";"))
    assert rows[0][0] == "agent" and len(rows) == 7
    assert any(x[1].startswith("'=") for x in rows[1:])                          # formule neutralisée


def test_silencieux_par_l_indexeur(papp, db, world, tmp_path):
    import datetime as dt
    from .fake_indexer import wazuh_time
    d = tmp_path / "wazuh"
    d.mkdir()
    now = dt.datetime.now(dt.timezone.utc)

    def doc(i, agent, when):
        return {"_index": "wazuh-alerts-4.x-x", "_id": i, "_source": {"@timestamp": when.isoformat().replace("+00:00", "Z"),
                "timestamp": wazuh_time(when), "agent": {"id": agent}, "rule": {"id": "1", "level": 3}}}
    idx = FakeIndexer(d, docs=[doc("e1", "001", now - dt.timedelta(minutes=5)), doc("e2", "003", now - dt.timedelta(days=2)),
                               doc("e3", "007", now)]).start()
    api = FakeWazuhApi(d, reuse_pki=True).start()          # même autorité que l'indexeur, comme chez un client
    try:
        configure(papp, db, api, wazuh_indexer_url=idx.url, wazuh_indexer_user=IDX_USER, wazuh_indexer_password=IDX_PASSWORD)
        a = login(papp, db, "analyst_acme")
        assert a.post("/api/v1/parc/ACME/refresh").status_code == 200
        agents = by_id(a.get("/api/v1/parc").json())
        assert agents["001"]["last_event_at"] and agents["001"]["silent"] is False
        assert agents["003"]["silent"] is True                                  # actif, dernier événement il y a 2 jours
        assert agents["002"]["silent"] is None                                  # déconnecté : la question ne se pose pas
        body = [x for x in idx.searches() if "aggs" in x][0]
        assert set(body["query"]["bool"]["filter"][0]["terms"]["agent.id"]) == {"001", "002", "003", "004", "005", "006"}
    finally:
        api.stop()
        idx.stop()


def test_releve_de_fond(papp, db, world, wapi, settings):
    configure(papp, db, wapi)
    from keryx.db import make_engine, make_session_factory
    from keryx.security import SecretBox
    factory = make_session_factory(make_engine(settings.database_url))
    assert routes_parc.poll_all(factory, settings, SecretBox(settings.secret_key)) == 1
    fresh(db)
    assert db.scalars(select(WazuhAgent)).first() is not None


def test_parc_au_pilotage_et_au_rapport(papp, db, world, wapi):
    configure(papp, db, wapi)
    m = login(papp, db, "manager")
    assert m.post("/api/v1/parc/ACME/refresh").status_code == 200
    d = m.get("/api/v1/dashboard?client=ACME").json()["parc"]
    assert d["agents"] == 6 and d["by_status"]["disconnected"] == 2 and d["down24"] == 1 and d["outdated"] == 2
    assert d["availability_percent"] is not None and d["least_available"][0]["agent"] in ("002", "004")
    r = m.get("/api/v1/reports/period?client=ACME").json()
    assert r["parc"]["agents"] == 6
    assert m.get("/api/v1/dashboard?client=DELTA").json()["parc"] is None         # aucun relevé pour DELTA


# ---------------------------------------------------------------- corrections de la revue de code

def test_ticket_manuel_notifie_le_client(settings, db, wapi, monkeypatch, request):
    from keryx import notify
    from keryx.models import Notification
    from .test_notifications import FakeSMTP
    FakeSMTP.sent, FakeSMTP.fail = [], False
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    settings.smtp_host, settings.wazuh_allow_loopback = "smtp.example.eu", True
    app = create_app(settings)
    request.getfixturevalue("world")
    acme = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    acme.contact_emails = ["rssi@acme.example"]
    db.commit()
    configure(app, db, wapi)
    a = login(app, db, "analyst_acme")
    a.post("/api/v1/parc/ACME/refresh")
    assert a.post("/api/v1/parc/ACME/agents/002/ticket").status_code == 201
    fresh(db)
    assert {n.status for n in db.scalars(select(Notification))} == {"envoye"} and len(FakeSMTP.sent) == 1


def test_ticket_manuel_jamais_sous_le_seuil(settings, db, wapi, request):
    settings.wazuh_allow_loopback, settings.min_rule_level = True, 12
    app = create_app(settings)
    request.getfixturevalue("world")
    configure(app, db, wapi)
    a = login(app, db, "analyst_acme")
    a.post("/api/v1/parc/ACME/refresh")
    r = a.post("/api/v1/parc/ACME/agents/002/ticket")
    assert r.status_code == 201 and r.json()["ref"]


def test_groupe_default_refuse_et_agents_d_un_autre_client_ecartes(papp, db, world, wapi):
    adm = configure(papp, db, wapi)                                 # ACME : groupe « acme »
    for group in ("default",):
        r = adm.patch("/api/v1/admin/clients/DELTA", json={"wazuh_api_url": wapi.url, "wazuh_api_user": USER,
                                                           "wazuh_api_password": PASSWORD, "wazuh_api_group": group})
        assert r.status_code == 422 and "default" in r.text
    assert adm.patch("/api/v1/admin/clients/DELTA", json={"wazuh_api_url": wapi.url, "wazuh_api_user": USER,
                                                          "wazuh_api_password": PASSWORD, "wazuh_api_group": "delta"}).status_code == 200
    # Un agent de DELTA porte AUSSI le groupe « acme » : il n'est jamais lu pour ACME
    for x in wapi.agents:
        if x["id"] == "007":
            x["group"] = ["default", "delta", "acme"]
    a = login(papp, db, "analyst_acme")
    assert a.post("/api/v1/parc/ACME/refresh").status_code == 200
    assert "007" not in by_id(a.get("/api/v1/parc?client=ACME").json())


def test_changement_de_manager_efface_l_etat_et_separe_l_historique(papp, db, world, wapi, tmp_path):
    adm = configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")
    assert a.post("/api/v1/parc/ACME/refresh").status_code == 200
    d2 = tmp_path / "api2"
    d2.mkdir()
    other = FakeWazuhApi(d2).start()
    try:
        other.agents = [x for x in other.agents if x["id"] in ("000", "001")]
        other.agents[1]["status"], other.agents[1]["name"] = "disconnected", "autre-machine"
        assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_api_url": other.url, "wazuh_api_user": USER,
                                                             "wazuh_api_password": PASSWORD, "wazuh_ca_pem": other.ca_pem}).status_code == 200
        p = a.get("/api/v1/parc?client=ACME").json()
        assert p["agents"] == [] and p["manager_version"] is None and p["polled_at"] is None   # ancien état effacé
        assert a.post("/api/v1/parc/ACME/refresh").status_code == 200
        d = a.get("/api/v1/parc/ACME/agents/001").json()
        assert d["name"] == "autre-machine" and [c["status"] for c in d["changes"]] == ["disconnected"]   # pas l'historique de l'ancien 001
    finally:
        other.stop()


def test_export_csv_cellules_vides_sans_apostrophe(papp, db, world, wapi):
    configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")
    a.post("/api/v1/parc/ACME/refresh")
    rows = list(csv.reader(io.StringIO(a.get("/api/v1/parc/ACME/export.csv").text), delimiter=";"))
    jamais = next(r for r in rows if r[0] == "005")                 # jamais connecté : pas de version ni de contact
    assert "'" not in jamais and jamais[4] == "" and jamais[8] == ""


def test_numero_en_double_dans_un_releve(papp, db, world, wapi):
    wapi.agents.append(dict(wapi.agents[1]))                        # 001 renvoyé deux fois (pagination décalée)
    configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")
    r = a.post("/api/v1/parc/ACME/refresh")
    assert r.status_code == 200 and r.json()["agents"] == 6


def test_erreur_conservee_si_rien_ne_change(papp, db, world, wapi):
    adm = configure(papp, db, wapi)
    wapi.mode = "500"
    login(papp, db, "analyst_acme").post("/api/v1/parc/ACME/refresh")
    body = {"contact_emails": ["soc@acme.example"], "wazuh_api_url": wapi.url, "wazuh_api_group": "acme"}
    assert adm.patch("/api/v1/admin/clients/ACME", json=body).status_code == 200   # même adresse, même groupe
    acme = next(x for x in adm.get("/api/v1/admin/clients").json()["items"] if x["key"] == "ACME")
    assert acme["wazuh_agents_error"]


def test_plus_de_5000_agents_lots_vers_l_indexeur(monkeypatch):
    from keryx import wazuh_agents as wa
    calls = []
    monkeypatch.setattr(wa, "_last_events_batch", lambda cfg, ids: calls.append(len(ids)) or {})
    wa.last_events(None, [f"{i:05d}" for i in range(12000)])
    assert calls == [5000, 5000, 2000]


def test_erreur_reseau_de_l_indexeur_devient_erreur_d_indexeur(monkeypatch):
    from keryx import wazuh_agents as wa
    from keryx import wazuh_context as wz

    def boom(cfg, ids):
        raise TimeoutError
    monkeypatch.setattr(wa, "_last_events_batch", boom)
    with pytest.raises(wz.IndexerError):
        wa.last_events(None, ["001"])


def test_reprise_des_syntheses_vides(settings):
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("m0020", Path(__file__).parents[1] / "migrations/versions/0020_synthese_vide.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m._blank("<p><br></p>") and m._blank("<p>&nbsp; </p>") and not m._blank("<p>x</p>") and not m._blank('<p><img src="a"></p>')


def test_silencieux_ne_lit_que_la_source_du_client(papp, db, world, tmp_path):
    """Indexeur partagé (ADR-0031) : l'agent 003 d'un autre manager émet encore, celui du client est muet depuis
    deux jours. Avec la source du client réglée, l'événement récent de l'autre manager ne masque pas le silence."""
    import datetime as dt
    from .fake_indexer import wazuh_time
    d = tmp_path / "wazuh"
    d.mkdir()
    now = dt.datetime.now(dt.timezone.utc)

    def doc(i, agent, when, manager):
        return {"_index": "wazuh-alerts-4.x-x", "_id": i, "_source": {"@timestamp": when.isoformat().replace("+00:00", "Z"),
                "timestamp": wazuh_time(when), "agent": {"id": agent}, "manager": {"name": manager},
                "rule": {"id": "1", "level": 3}}}
    idx = FakeIndexer(d, docs=[doc("e1", "003", now - dt.timedelta(days=2), "manager-acme"),
                               doc("e2", "003", now, "manager-autre-client")]).start()
    api = FakeWazuhApi(d, reuse_pki=True).start()
    try:
        configure(papp, db, api, wazuh_indexer_url=idx.url, wazuh_indexer_user=IDX_USER, wazuh_indexer_password=IDX_PASSWORD,
                  wazuh_indexer_source="manager:manager-acme")
        a = login(papp, db, "analyst_acme")
        assert a.post("/api/v1/parc/ACME/refresh").status_code == 200
        assert by_id(a.get("/api/v1/parc").json())["003"]["silent"] is True
        body = [x for x in idx.searches() if "aggs" in x][0]
        assert {"term": {"manager.name": "manager-acme"}} in body["query"]["bool"]["filter"]
    finally:
        api.stop()
        idx.stop()


def test_pagination_filtre_et_recherche_cote_serveur(papp, db, world, wapi):
    """Un parc de milliers d'agents n'est pas envoyé d'un bloc : compteurs des cartes sur tout le parc, liste filtrée,
    cherchée, triée (le plus urgent en tête) et découpée par le serveur."""
    import datetime as dt
    configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")
    assert a.post("/api/v1/parc/ACME/refresh").status_code == 200
    acme = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    now = utcnow()
    for i in range(54):
        db.add(WazuhAgent(tenant_id=acme.id, agent_id=f"{100 + i}", name=f"poste-{i:02d}", ip=f"10.9.0.{i}", os_name="Windows",
                          version="4.12.0", status="active", groups=["acme"], status_since=now - dt.timedelta(days=1)))
    db.commit()
    p = a.get("/api/v1/parc", params={"per_page": 25}).json()
    assert p["total"] == 60 and p["matched"] == 60 and p["pages"] == 3 and len(p["agents"]) == 25
    assert p["counts"]["all"] == 60 and p["counts"]["active"] >= 54 and p["counts"]["down24"] == 1
    assert p["agents"][0]["down24"]                                         # le plus urgent en tête de la page 1
    p3 = a.get("/api/v1/parc", params={"per_page": 25, "page": 99}).json()
    assert p3["page"] == 3 and len(p3["agents"]) == 10                       # au-delà : dernière page
    assert a.get("/api/v1/parc", params={"per_page": 7}).json()["per_page"] == 50   # taille hors liste : 50
    d = a.get("/api/v1/parc", params={"filtre": "disconnected"}).json()
    assert d["matched"] == d["counts"]["disconnected"] and all(x["status"] == "disconnected" for x in d["agents"])
    assert d["counts"]["all"] == 60                                          # compteurs inchangés par le filtre
    s = a.get("/api/v1/parc", params={"q": "POSTE-0"}).json()
    assert s["matched"] == 10 and {x["name"] for x in s["agents"]} == {f"poste-0{i}" for i in range(10)}
    assert a.get("/api/v1/parc", params={"filtre": "inconnu"}).json()["matched"] == 60
    assert a.get("/api/v1/parc", params={"q": "x" * 101}).status_code == 422


def test_historique_lu_par_periode_meme_frise_que_tout_l_historique(papp, db, world, wapi):
    """L'historique est conservé sans limite (ADR-0030) mais n'est lu que pour la période : la frise et la
    disponibilité obtenues sont exactement celles calculées sur tout l'historique."""
    import datetime as dt
    import random
    from keryx import wazuh_agents as wa
    configure(papp, db, wapi)
    acme = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    rng = random.Random(7)
    now = utcnow()
    at, state = now - dt.timedelta(days=90), "active"
    while at < now:
        state = rng.choice([s for s in ("active", "disconnected", "pending") if s != state])
        db.add(WazuhAgentEvent(tenant_id=acme.id, agent_id="900", status=state, previous=None, at=at,
                               source=acme.wazuh_api_url or ""))
        at += dt.timedelta(hours=rng.randint(1, 60))
    db.add(WazuhAgentEvent(tenant_id=acme.id, agent_id="900", status="active", previous=None, at=now - dt.timedelta(days=3),
                           source="https://autre-manager:55000"))         # autre manager : jamais compté
    db.commit()
    tout = [e for e in db.scalars(select(WazuhAgentEvent).where(WazuhAgentEvent.agent_id == "900")
                                  .order_by(WazuhAgentEvent.at)) if e.source == (acme.wazuh_api_url or "")]
    for jours in (7, 30):
        debut = now - dt.timedelta(days=jours)
        borne = wa.history_window(db, {acme.id: acme}, debut, now, "900")[(acme.id, "900")]
        assert len(borne) < len(tout)
        assert wa.timeline(borne, debut, now) == wa.timeline(tout, debut, now)


# ---------------------------------------------------------------- même manager sous deux adresses (ADR-0056)
def _autre_adresse(fake):
    return fake.url.replace("127.0.0.1", "localhost")


def _conflits(db):
    fresh(db)
    return {t.key: bool(t.wazuh_api_conflit) for t in db.scalars(select(Tenant)) if t.key in ("ACME", "DELTA")}


@pytest.mark.parametrize("groupe_acme,groupe_delta", [(None, None), ("acme", None), (None, "delta"), ("acme", "acme")])
def test_meme_manager_sous_deux_adresses_arrete_les_deux_releves(papp, db, world, wapi, groupe_acme, groupe_delta):
    """Sans ce contrôle, un client sans groupe voyait les machines de l'autre [PDIS IV.3.8.g]."""
    adm = configure(papp, db, wapi, group=groupe_acme)
    a, d = login(papp, db, "analyst_acme"), login(papp, db, "analyst_delta")
    assert a.post("/api/v1/parc/ACME/refresh").status_code == 200
    configure(papp, db, wapi, client="DELTA", group=groupe_delta, wazuh_api_url=_autre_adresse(wapi))
    r = d.post("/api/v1/parc/DELTA/refresh")
    assert r.status_code == 502 and "même adresse" in r.json()["detail"] and "ACME" not in r.text
    assert _conflits(db) == {"ACME": True, "DELTA": True} and db.scalars(select(WazuhAgent)).all() == []
    # L'autre relevé s'arrête aussi, sans même interroger le manager ; l'équipe d'ACME ne lit pas le nom de DELTA
    avant = len(wapi.requests)
    r = a.post("/api/v1/parc/ACME/refresh")
    assert r.status_code == 502 and "DELTA" not in r.text and len(wapi.requests) == avant
    p = a.get("/api/v1/parc?client=ACME").json()
    assert p["agents"] == [] and "même adresse" in p["error"]
    # L'Admin, lui, sait quel client corriger
    vus = {x["key"]: x["wazuh_api_conflit"] for x in adm.get("/api/v1/admin/clients").json()["items"]}
    assert vus["ACME"] == "DELTA" and vus["DELTA"] == "ACME"
    fresh(db)
    traces = db.scalars(select(AuditEntry).where(AuditEntry.action == "parc.conflit_manager")).all()
    assert len(traces) == 2 and all("ACME" not in str(e.details) and "DELTA" not in str(e.details) for e in traces)


def test_conflit_de_manager_leve_par_la_meme_adresse(papp, db, world, wapi, settings):
    adm = configure(papp, db, wapi, group="acme")
    configure(papp, db, wapi, client="DELTA", group=None, wazuh_api_url=_autre_adresse(wapi))
    assert routes_parc.poll_all(papp.state.SessionLocal, settings, papp.state.box) == 2
    assert _conflits(db) == {"ACME": True, "DELTA": True}
    # La même adresse sans groupe reste refusée ; avec un groupe chacun, les deux relevés reprennent
    corps = {"wazuh_api_url": wapi.url, "wazuh_api_user": USER, "wazuh_api_password": PASSWORD}
    assert adm.patch("/api/v1/admin/clients/DELTA", json=corps).status_code == 422
    assert _conflits(db) == {"ACME": True, "DELTA": True}
    assert adm.patch("/api/v1/admin/clients/DELTA", json={**corps, "wazuh_api_group": "delta"}).status_code == 200
    assert _conflits(db) == {"ACME": False, "DELTA": False}
    routes_parc.poll_all(papp.state.SessionLocal, settings, papp.state.box)
    fresh(db)
    cles = {t.id: t.key for t in db.scalars(select(Tenant))}
    vus = {(cles[x.tenant_id], x.agent_id) for x in db.scalars(select(WazuhAgent))}
    assert ("DELTA", "007") in vus and ("ACME", "001") in vus and ("ACME", "007") not in vus and ("DELTA", "001") not in vus


def test_deux_managers_distincts_aux_memes_numeros_restent_separes(papp, db, world, wapi, tmp_path):
    """Mêmes numéros et mêmes noms chez deux managers différents : ce n'est pas le même enregistrement, aucun conflit."""
    d2 = tmp_path / "api2"
    d2.mkdir()
    autre = FakeWazuhApi(d2).start()
    try:
        autre.agents = [{**x, "dateAdd": "2026-01-01T00:00:0%s+00:00" % x["id"][-1]} if x["id"] != "000" else x for x in autre.agents]
        configure(papp, db, wapi, group=None)
        configure(papp, db, autre, client="DELTA", group=None)
        assert login(papp, db, "analyst_acme").post("/api/v1/parc/ACME/refresh").status_code == 200
        assert login(papp, db, "analyst_delta").post("/api/v1/parc/DELTA/refresh").status_code == 200
        assert _conflits(db) == {"ACME": False, "DELTA": False}
    finally:
        autre.stop()


@pytest.mark.parametrize("mode", ["data_liste", "jeton_accent"])
def test_reponse_mal_formee_signalee_a_l_equipe(papp, db, world, wapi, mode):
    configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")
    wapi.mode = mode
    r = a.post("/api/v1/parc/ACME/refresh")
    assert r.status_code == 502 and "API du manager Wazuh" in r.json()["detail"] and "MARQUEUR" not in r.text
    assert a.get("/api/v1/parc?client=ACME").json()["error"] == r.json()["detail"]


def test_erreur_imprevue_du_releve_signalee_sans_detail(papp, db, world, wapi, monkeypatch):
    configure(papp, db, wapi)
    a = login(papp, db, "analyst_acme")

    def casse(cfg):
        raise RuntimeError("MARQUEUR /srv/keryx")

    monkeypatch.setattr(routes_parc.wa, "fetch", casse)
    r = a.post("/api/v1/parc/ACME/refresh")
    assert r.status_code == 502 and "MARQUEUR" not in r.text
    assert "réponse inattendue" in a.get("/api/v1/parc?client=ACME").json()["error"]


# ---------------------------------------------------------------- conflit de manager : cas trouvés à la revue
INSTANT = datetime.fromisoformat("2026-01-01T00:00:00+00:00")
ADRESSES = {"ACME": "https://m.exemple.test:55000", "DELTA": "https://10.1.1.1:55000", "GAMMA": "https://alias.exemple.test:55000"}


def _agents(*groupes):
    return [{"agent_id": f"00{i}", "name": f"srv-{g}", "ip": None, "os_name": None, "os_version": None, "version": "4.12.0",
             "status": "active", "groups": [g], "node": None, "last_keepalive": None, "registered_at": INSTANT}
            for i, g in enumerate(groupes, 1)]


@pytest.fixture
def commun(papp, db, world, settings, monkeypatch):
    """Un manager, trois agents (acme, delta, gamma), relevé sous l'adresse de chaque client. Réseau simulé."""
    def fetch(cfg):
        return wa.Snapshot("4.12.0", [dict(a) for a in _agents("acme", "delta", "gamma") if not cfg.group or cfg.group in a["groups"]])

    monkeypatch.setattr(wa, "fetch", fetch)

    def regler(cle, groupe=None):
        fresh(db)
        t = db.scalars(select(Tenant).where(Tenant.key == cle)).first() or Tenant(key=cle, name=cle)
        db.add(t)
        db.flush()
        t.wazuh_api_url, t.wazuh_api_group = ADRESSES[cle], groupe
        t.wazuh_api_user = papp.state.box.encrypt("u", f"wazuh_api_user:{t.id}")
        t.wazuh_api_password = papp.state.box.encrypt("p", f"wazuh_api_password:{t.id}")
        db.commit()
        return t.id

    def relever(ident):
        with portee.session_systeme(papp.state.SessionLocal, "essai") as s:
            r = routes_parc.refresh_tenant(s, settings, papp.state.box, s.get(Tenant, ident))
            s.commit()
            return r
    return regler, relever


def _parcs(db):
    fresh(db)
    cles = {t.id: t.key for t in db.scalars(select(Tenant))}
    out = {}
    for x in db.scalars(select(WazuhAgent)):
        out.setdefault(cles[x.tenant_id], set()).add(x.name)
    db.rollback()
    return out


def test_trois_clients_sur_un_manager_sous_trois_adresses(db, commun):
    """Les parcs des deux premiers sont effacés au constat : la preuve reste, le troisième est reconnu aussi."""
    regler, relever = commun
    ids = [regler(c) for c in ADRESSES]
    assert "erreur" not in relever(ids[0]) and relever(ids[1])["erreur"] == routes_parc.CONFLIT
    for _ in range(2):
        assert relever(ids[2])["erreur"] == routes_parc.CONFLIT and _parcs(db) == {}
        assert all(relever(i)["erreur"] == routes_parc.CONFLIT for i in ids)


def test_un_groupe_change_ne_leve_pas_le_conflit(papp, db, commun):
    """Un groupe mal saisi chez l'un laisserait l'autre, sans groupe, tout lire."""
    regler, relever = commun
    a, d = regler("ACME"), regler("DELTA")
    relever(a), relever(d)
    assert login(papp, db, "admin").patch("/api/v1/admin/clients/ACME", json={"wazuh_api_group": "acmee"}).status_code == 200
    for _ in range(2):
        assert relever(a)["erreur"] == relever(d)["erreur"] == routes_parc.CONFLIT and _parcs(db) == {}


def test_client_detruit_ou_plus_releve_le_survivant_doit_avoir_un_groupe(papp, db, commun):
    regler, relever = commun
    a, d = regler("ACME"), regler("DELTA")
    relever(a), relever(d)
    adm = login(papp, db, "admin")
    assert adm.patch("/api/v1/admin/clients/DELTA", json={"wazuh_api_url": None}).status_code == 200
    assert relever(a)["erreur"] == routes_parc.CONFLIT_SEUL and _parcs(db) == {}
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_api_group": "acme"}).status_code == 200
    assert "erreur" not in relever(a) and _parcs(db) == {"ACME": {"srv-acme"}}


def test_client_parti_vers_un_autre_manager(papp, db, commun, monkeypatch):
    """DELTA a maintenant son propre manager, mais ses anciens agents sont encore sur celui d'ACME, qui n'a pas de groupe."""
    regler, relever = commun
    a, d = regler("ACME"), regler("DELTA")
    fresh(db)
    db.get(Tenant, a).wazuh_manager_dedie = True            # déclaré à tort avant le constat
    db.commit()
    relever(a), relever(d)
    adm = login(papp, db, "admin")
    assert adm.patch("/api/v1/admin/clients/DELTA", json={"wazuh_api_url": "https://neuf.exemple.test:55000"}).status_code == 200
    for _ in range(2):
        assert relever(a)["erreur"] == routes_parc.CONFLIT_SEUL and _parcs(db) == {}
    fresh(db)
    assert db.get(Tenant, a).wazuh_manager_dedie is False
    db.get(Tenant, a).wazuh_manager_dedie = True            # redéclaré en connaissance de cause
    db.commit()
    assert "erreur" not in relever(a) and set(_parcs(db)) == {"ACME"}


def test_empreintes_videes_par_un_releve_reussi_non_vide(papp, db, commun):
    """Des empreintes périmées bloqueraient plus tard un client parti avec ses agents sur un manager à lui."""
    regler, relever = commun
    a, d = regler("ACME", "acme"), regler("DELTA")
    relever(a), relever(d)
    fresh(db)
    assert db.get(Tenant, a).wazuh_api_preuves and db.get(Tenant, d).wazuh_api_preuves
    t = db.get(Tenant, d)
    t.wazuh_api_url, t.wazuh_api_group, t.wazuh_api_conflit = ADRESSES["ACME"], "delta", None
    db.commit()
    assert "erreur" not in relever(a) and "erreur" not in relever(d)
    assert _parcs(db) == {"ACME": {"srv-acme"}, "DELTA": {"srv-delta"}}
    assert db.get(Tenant, a).wazuh_api_preuves is None and db.get(Tenant, d).wazuh_api_preuves is None


def test_conflit_constate_pendant_un_releve_rien_n_est_reecrit(db, commun, monkeypatch):
    """L'adresse change, ou un conflit est constaté, pendant que le manager répond : ce relevé n'écrit rien."""
    regler, relever = commun
    a = regler("ACME")
    vrai = wa.fetch

    def fetch(cfg):
        snap = vrai(cfg)
        if os.environ.get("KERYX_TEST_PG_URL"):      # SQLite : une seule écriture à la fois, le cas n'existe pas
            fresh(db)
            db.get(Tenant, a).wazuh_api_url = "https://autre.exemple.test:55000"
            db.commit()
        return snap

    monkeypatch.setattr(wa, "fetch", fetch)
    r = relever(a)
    assert (r == {"erreur": routes_parc.CHANGE} and _parcs(db) == {}) if os.environ.get("KERYX_TEST_PG_URL") else "erreur" not in r


@pytest.mark.skipif(not os.environ.get("KERYX_TEST_PG_URL"), reason="relevés simultanés : PostgreSQL seulement")
def test_premiers_releves_simultanes(db, commun, monkeypatch):
    regler, relever = commun
    ids = [regler("ACME"), regler("DELTA")]
    barriere, vrai, erreurs = threading.Barrier(2), wa.fetch, []

    def fetch(cfg):
        barriere.wait(20)
        return vrai(cfg)

    def un(i):
        try:
            relever(i)
        except Exception as exc:  # noqa: BLE001
            erreurs.append(exc)

    monkeypatch.setattr(wa, "fetch", fetch)
    fils = [threading.Thread(target=un, args=(i,)) for i in ids]
    [f.start() for f in fils], [f.join() for f in fils]
    assert erreurs == [] and _parcs(db) == {} and _conflits(db) == {"ACME": True, "DELTA": True}
