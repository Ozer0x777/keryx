"""Contexte d'un client (ADR-0053) : versions, conflit d'écriture, interne au SOC, détruit avec le client."""
import io
import zipfile

from keryx import restitution
from keryx.models import AuditEntry, ContexteClient, Tenant

from .conftest import ALERT_SSH_BRUTEFORCE, ingest, login

URL = "/api/v1/contexte/ACME"


def test_versions_et_conflit(app, db, world):
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    assert a.get(URL).json()["version"] == 0
    r = a.put(URL, json={"markdown": "## Consignes\r\n- Ne pas isoler **dc-01**\n", "version": 0})
    assert r.status_code == 200 and r.json()["version"] == 1 and r.json()["markdown"] == "## Consignes\n- Ne pas isoler **dc-01**"
    r = m.put(URL, json={"markdown": "écrasé", "version": 0})          # lu avant l'enregistrement de l'analyste
    assert r.status_code == 409 and "analyst_acme" in r.text
    assert m.put(URL, json={"markdown": "Suite", "version": 1}).json()["version"] == 2
    assert m.put(URL, json={"markdown": " Suite\n", "version": 2}).json()["version"] == 2     # identique : pas de version
    assert [v["version"] for v in a.get(URL + "/versions").json()["items"]] == [2, 1]
    assert "dc-01" in a.get(URL, params={"version": 1}).json()["markdown"]
    assert a.get(URL, params={"version": 9}).status_code == 404
    assert a.put(URL, json={"markdown": "x" * 20_001, "version": 2}).status_code == 422
    db.expire_all()
    traces = db.query(AuditEntry).filter_by(action="contexte.modifie").all()
    assert len(traces) == 2 and "dc-01" not in str([t.details for t in traces])


def test_interne_au_soc(app, db, world, alert):
    """[PDIS IV.3.8.g] Ni le client, ni l'Admin, ni l'équipe d'un autre client ; absent de la fiche vue par le client."""
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    login(app, db, "analyst_acme").put(URL, json={"markdown": "SECRETDUSOC", "version": 0})
    c = login(app, db, "client_acme")
    for compte in (c, login(app, db, "admin")):
        for r in (compte.get(URL), compte.get(URL + "/versions"), compte.put(URL, json={"markdown": "x", "version": 1})):
            assert r.status_code == 403 and "SECRETDUSOC" not in r.text
    assert "SECRETDUSOC" not in c.get("/api/v1/tickets/ACME-1").text
    a = login(app, db, "analyst_acme")
    assert a.get("/api/v1/contexte/DELTA").status_code == a.get("/api/v1/contexte/INCONNU").status_code == 404


def test_absent_de_l_export_et_detruit(app, db, world, settings):
    login(app, db, "analyst_acme").put(URL, json={"markdown": "SECRETDUSOC", "version": 0})
    db.expire_all()
    t = db.query(Tenant).filter_by(key="ACME").one()
    contenu, _ = restitution.export_bytes(db, settings, t, "test")
    z = zipfile.ZipFile(io.BytesIO(contenu))
    assert not any(b"SECRETDUSOC" in z.read(n) for n in z.namelist())
    assert restitution.destroy_client(db, settings, t, "test", dry_run=True)["contexte"] == 1
    assert db.query(ContexteClient).count() == 1
