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


def test_valeur_d_un_client_jamais_envoyee_au_wazuh_d_un_autre(app, db, world, alert):
    """[PDIS IV.3.8.g] Le manager suit deux clients : chaque lien porte la valeur de son client."""
    for cle, ip in (("ACME", "198.51.100.47"), ("DELTA", "198.51.100.99")):
        ingest(app, world["keys"][cle], {**alert(ALERT_SSH_BRUTEFORCE), "data": {"srcip": ip}})
    for cle in ("ACME", "DELTA"):
        db.query(Tenant).filter_by(key=cle).one().wazuh_recherche_url = f"https://wazuh-{cle.lower()}.exemple/x?q={{valeur}}"
    db.commit()
    liens = login(app, db, "manager").get("/api/v1/recherche", params={"q": "198.51"}).json()["wazuh"]
    assert sorted((x["client"], x["url"]) for x in liens) == [
        ("ACME", "https://wazuh-acme.exemple/x?q=198.51.100.47"), ("DELTA", "https://wazuh-delta.exemple/x?q=198.51.100.99")]


def test_caractere_nul_et_date_extreme_refuses_sans_erreur_500(app, db, world):
    a = login(app, db, "analyst_acme")
    for chemin in ("/api/v1/recherche?q=ab%00", "/api/v1/tickets?q=a%00b", "/api/v1/tickets?regle=%00", "/api/v1/tickets/AC%00-1",
                   "/api/v1/tickets?vu_depuis=0001-01-01T00:00:00%2B14:00"):
        r = a.get(chemin)
        assert r.status_code == 422 and r.headers["X-Frame-Options"] == "DENY", chemin
    assert a.put("/api/v1/contexte/ACME", json={"markdown": "a\x00b", "version": 0}).status_code == 422


def test_filtre_client_vide_lu_comme_les_compteurs(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    a = login(app, db, "analyst_acme")
    assert a.get("/api/v1/tickets?client=,").json()["total"] == a.get("/api/v1/tickets/counts?client=,").json()["total"] == 1


def test_alertes_brutes_lues_seulement_si_le_reste_ne_trouve_rien(app, db, world, alert):
    """ADR-0052, complément du 30/12/2026 : une valeur présente dans la seule alerte brute reste trouvée."""
    ingest(app, world["keys"]["ACME"], {**alert(ALERT_SSH_BRUTEFORCE), "data": {"srcip": "198.51.100.47", "note": "motrareunique"}})
    a = login(app, db, "analyst_acme")
    for q in ("motrareunique", "198.51.100.47"):
        (x,) = a.get("/api/v1/recherche", params={"q": q}).json()["items"]
        assert x["ref"] == "ACME-1" and any(o["ou"] == "alerte" for o in x["trouve"]), q
    assert login(app, db, "analyst_delta").get("/api/v1/recherche", params={"q": "motrareunique"}).json()["items"] == []
    assert "raw_alerts" not in str(recherche.condition("abc", True, alertes=False)) and "raw_alerts" in str(recherche.condition("abc", True))
