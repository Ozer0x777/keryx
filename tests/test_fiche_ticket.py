"""Fiche ticket (ADR-0051) : faits et repères de l'alerte, alerte brute complète, lien Wazuh par nom d'agent."""
import hashlib
import json

from keryx import alerte_wazuh, wazuh_context

from .conftest import ALERT_CRITICAL, ALERT_SSH_BRUTEFORCE, ingest, login


def test_alerte_brute_pour_l_equipe_seulement(app, db, world, alert):
    """Cloisonnement : l'alerte brute n'est lue que par l'équipe du client [PDIS IV.3.8.g]."""
    a1 = alert(ALERT_SSH_BRUTEFORCE)
    ingest(app, world["keys"]["ACME"], a1)
    ingest(app, world["keys"]["DELTA"], alert(ALERT_SSH_BRUTEFORCE))
    a = login(app, db, "analyst_acme")
    r = a.get("/api/v1/tickets/ACME-1/alertes")
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["total"] == 1 and d["position"] == 0 and json.loads(d["brut"]) == a1
    assert hashlib.sha256(d["brut"].encode()).hexdigest() == d["sha256"]
    assert a.get("/api/v1/tickets/ACME-1/alertes", params={"position": 1}).status_code == 404
    assert a.get("/api/v1/tickets/ACME-1/alertes", params={"position": -1}).status_code == 422
    assert a.get("/api/v1/tickets/DELTA-1/alertes").status_code == 404
    c = login(app, db, "client_acme")
    assert c.get("/api/v1/tickets/ACME-1/alertes").status_code == 403


def test_faits_et_reperes(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    ingest(app, world["keys"]["ACME"], alert(ALERT_CRITICAL))
    ingest(app, world["keys"]["DELTA"], alert(ALERT_SSH_BRUTEFORCE))       # même règle, autre client : jamais comptée
    a = login(app, db, "analyst_acme")
    t = a.get("/api/v1/tickets/ACME-1").json()
    assert t["alerte"] == alerte_wazuh.faits(ALERT_SSH_BRUTEFORCE) and t["alerte"]["journal"]
    assert t["reperes"]["regle_tickets"] == 1 and t["reperes"]["regle_averes"] == 0 and t["reperes"]["reglages"] == []
    assert t["reperes"]["machine_30j"] >= 1
    assert t["description_modifiee"] is False
    r = a.put("/api/v1/tickets/ACME-1/body", json={"body_html": "<p>Précisé par l'analyste</p>"})
    assert r.status_code == 200, r.text
    assert a.get("/api/v1/tickets/ACME-1").json()["description_modifiee"] is True
    vue = login(app, db, "client_acme").get("/api/v1/tickets/ACME-1").json()
    assert not {"alerte", "reperes", "description_modifiee"} & set(vue)


def test_faits_selon_le_format():
    base = {"rule": {"id": "1", "level": 10}, "agent": {"id": "1", "name": "a"}}
    f = alerte_wazuh.faits({**base, "data": {"srcip": "192.0.2.1", "dstuser": "root"}, "location": "/var/log/auth.log"})
    assert (f["source"], f["compte"], f["emplacement"], f["journal"]) == ("192.0.2.1", "root", "/var/log/auth.log", None)
    f = alerte_wazuh.faits({**base, "data": {"win": {"eventdata": {"ipAddress": "-", "targetUserName": "jdoe"}}}})
    assert (f["source"], f["compte"]) == (None, "jdoe")
    assert alerte_wazuh.faits({"rule": "x"}) is None


def test_lien_wazuh_par_nom_d_agent():
    tpl = "https://wazuh.exemple/x?q=agent.name:%22{agent_name}%22&id={alert_id}"
    assert wazuh_context.validate_dashboard_template(tpl) == tpl
    commun = {"alert_id": "1.2", "agent_id": "7", "rule_id": "5712", "when": None, "index_pattern": None}
    assert wazuh_context.alert_link(tpl, agent_name="srv-web-01", **commun) == "https://wazuh.exemple/x?q=agent.name:%22srv-web-01%22&id=1.2"
    assert "evil" not in wazuh_context.alert_link(tpl, agent_name="x\") evil", **commun)
