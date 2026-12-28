"""Console des tickets (ADR-0050) : filtres par période, règle, machine, client et criticité, tri par dernière occurrence."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from keryx.models import Ticket

from .conftest import ALERT_CRITICAL, ALERT_NO_MITRE, ALERT_SSH_BRUTEFORCE, ingest, login


def prepare(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))    # ACME-1
    ingest(app, world["keys"]["ACME"], alert(ALERT_NO_MITRE))          # ACME-2
    ingest(app, world["keys"]["ACME"], alert(ALERT_CRITICAL))          # ACME-3
    ingest(app, world["keys"]["DELTA"], alert(ALERT_SSH_BRUTEFORCE))   # DELTA-1
    now = datetime.now(timezone.utc)
    for ref, heures in (("ACME-1", 1), ("ACME-2", 30), ("ACME-3", 200), ("DELTA-1", 2)):
        db.scalar(select(Ticket).where(Ticket.ref == ref)).last_seen_at = now - timedelta(hours=heures)
    db.commit()
    return now


def refs(c, **p):
    r = c.get("/api/v1/tickets", params=p)
    assert r.status_code == 200, r.text
    return [t["ref"] for t in r.json()["items"]]


def test_periode_et_tri_par_derniere_occurrence(app, db, world, alert):
    now = prepare(app, db, world, alert)
    m = login(app, db, "manager")
    assert refs(m, sort="last_seen") == ["ACME-1", "DELTA-1", "ACME-2", "ACME-3"]
    assert refs(m, sort="last_seen", vu_depuis=(now - timedelta(hours=24)).isoformat()) == ["ACME-1", "DELTA-1"]
    # Borne sans fuseau : lue en UTC ; borne haute exclue ; autre fuseau converti
    haut = (now - timedelta(hours=24)).replace(tzinfo=None).isoformat()
    assert refs(m, sort="last_seen", vu_avant=haut) == ["ACME-2", "ACME-3"]
    paris = (now - timedelta(hours=24)).astimezone(timezone(timedelta(hours=1))).isoformat()
    assert refs(m, sort="last_seen", vu_depuis=paris) == ["ACME-1", "DELTA-1"]
    assert m.get("/api/v1/tickets", params={"vu_depuis": "hier"}).status_code == 422


def test_regle_machine_criticite(app, db, world, alert):
    prepare(app, db, world, alert)
    m = login(app, db, "manager")
    un = next(t for t in m.get("/api/v1/tickets").json()["items"] if t["ref"] == "ACME-1")
    assert sorted(refs(m, regle=un["rule_id"])) == ["ACME-1", "DELTA-1"]
    assert refs(m, regle=un["rule_id"][:-1]) == []                      # valeur exacte, pas un préfixe
    assert "ACME-1" in refs(m, agent=un["agent_name"]) and refs(m, agent="%") == []
    assert refs(m, criticite="Critique") == ["ACME-3"]
    assert set(refs(m, criticite="Critique,Moyenne")) == {"ACME-1", "ACME-3", "DELTA-1"}
    assert m.get("/api/v1/tickets", params={"criticite": "Critique,Grave"}).status_code == 422


def test_plusieurs_clients_dans_la_portee(app, db, world, alert):
    """Cloisonnement : nommer un client hors de sa portée ne rend rien de lui, seul ou dans une liste [PDIS IV.3.8.g]."""
    prepare(app, db, world, alert)
    m, a = login(app, db, "manager"), login(app, db, "analyst_acme")
    assert set(refs(m, client="ACME,DELTA")) == {"ACME-1", "ACME-2", "ACME-3", "DELTA-1"}
    assert set(refs(a, client="ACME,DELTA")) == {"ACME-1", "ACME-2", "ACME-3"}
    assert refs(a, client="DELTA") == []
    assert m.get("/api/v1/tickets/counts", params={"client": "ACME,DELTA"}).json()["total"] == 4
    assert a.get("/api/v1/tickets/counts", params={"client": "ACME,DELTA"}).json()["total"] == 3
    assert a.get("/api/v1/tickets/counts", params={"client": "DELTA"}).json()["total"] == 0


def test_filtre_enregistre_garde_les_nouveaux_criteres(app, db, world):
    a = login(app, db, "analyst_acme")
    p = {"regle": "5712", "agent": "srv-web-01", "criticite": "Critique", "periode": "24h", "critical_unassigned": True}
    assert a.post("/api/v1/me/filters", json={"name": "bruit ssh", "params": {**p, "inconnu": "x"}}).json()["params"] == p
