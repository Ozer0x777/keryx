"""Palette Ctrl+K (ADR-0052) : recherche bornée aux clients de l'appelant, valeur complétée, lien de recherche Wazuh."""
import pytest

from keryx import recherche, wazuh_context
from keryx.models import AuditEntry, Tenant

from .conftest import ALERT_SSH_BRUTEFORCE, ingest, login


def test_recherche_bornee_aux_clients(app, db, world, alert):
    """[PDIS IV.3.8.g] Ni ticket ni valeur d'un autre client ; refus au rôle Client et à l'Admin."""
    ingest(app, world["keys"]["ACME"], {**alert(ALERT_SSH_BRUTEFORCE), "data": {"srcip": "198.51.100.47"}})
    ingest(app, world["keys"]["DELTA"], {**alert(ALERT_SSH_BRUTEFORCE), "data": {"srcip": "198.51.100.99"}})
    db.query(Tenant).filter_by(key="ACME").one().wazuh_recherche_url = "https://wazuh.exemple/x?q=%22{valeur}%22"
    db.commit()
    a = login(app, db, "analyst_acme")
    d = a.get("/api/v1/recherche", params={"q": "198.51"}).json()
    assert [x["ref"] for x in d["items"]] == ["ACME-1"]
    assert d["valeurs"] == [{"kind": "ip", "value": "198.51.100.47", "total": 1}]
    assert d["wazuh"] == [{"client": "ACME", "url": "https://wazuh.exemple/x?q=%22198.51.100.47%22"}]
    hit = next(x for x in d["items"][0]["trouve"] if x["ou"] == "alerte")
    assert (hit["champ"], hit["valeur"]) == ("data.srcip", "198.51.100.47")
    assert a.get("/api/v1/recherche", params={"q": "DELTA-1"}).json()["items"] == []
    assert a.get("/api/v1/recherche", params={"q": "x"}).status_code == 422
    db.expire_all()
    entree = db.query(AuditEntry).filter_by(action="ticket.search").order_by(AuditEntry.seq).first()
    assert "198.51" not in str(entree.details)
    for compte in ("client_acme", "admin"):
        assert login(app, db, compte).get("/api/v1/recherche", params={"q": "198.51"}).status_code == 403


def test_reference_exacte_en_premier(app, db, world, alert):
    for i in range(1, 12):
        ingest(app, world["keys"]["ACME"], {**alert(ALERT_SSH_BRUTEFORCE), "agent": {"id": str(i), "name": f"srv-{i}"}})
    a = login(app, db, "analyst_acme")
    assert a.get("/api/v1/recherche", params={"q": "acme-1"}).json()["items"][0]["ref"] == "ACME-1"


def test_champ_le_plus_court():
    brut = '{"full_log": "Failed password from 192.0.2.7 port 22", "data": {"srcip": "192.0.2.7"}}'
    assert recherche._champ_json(brut, "192.0.2") == ("data.srcip", "192.0.2.7")
    assert recherche._champ_json(brut, "absent") == (None, None)


def test_lien_de_recherche():
    tpl = "https://wazuh.exemple/x?q=%22{valeur}%22"
    assert wazuh_context.validate_dashboard_template(tpl, wazuh_context.SEARCH_VARIABLES) == tpl
    assert wazuh_context.search_link(tpl, "2001:db8::1") == "https://wazuh.exemple/x?q=%222001%3Adb8%3A%3A1%22"
    assert wazuh_context.search_link(tpl, 'x" OR *') is None and wazuh_context.search_link(None, "192.0.2.7") is None
    for mauvais in ("https://wazuh.exemple/x?q={alert_id}", "https://wazuh.exemple/x", "http://wazuh.exemple/{valeur}"):
        with pytest.raises(wazuh_context.ConfigError):
            wazuh_context.validate_dashboard_template(mauvais, wazuh_context.SEARCH_VARIABLES)
