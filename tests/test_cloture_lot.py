"""Clôture en lot en false positive. [ADR-0048, lot 7 et section 16.1, décision 1 ; PDIS IV.2.1.q, IV.3.8.g]"""
from sqlalchemy import select

from keryx import audit
from keryx.models import AuditEntry, InboxItem, Ticket, TicketEvent

from .conftest import ALERT_CRITICAL, ALERT_SSH_BRUTEFORCE, ingest, login

URL = "/api/v1/tickets/bulk-false-positive"
MOTIF = "Scanner interne déclaré par le client."


def _bruit(app, world, n, client="ACME", **agent):
    refs = []
    for i in range(n):
        a = {**ALERT_SSH_BRUTEFORCE, "id": f"{client}-{i}-{len(agent)}", "agent": {"id": f"5{i}{len(agent)}", "name": f"poste-{i}", **agent},
             "rule": {**ALERT_SSH_BRUTEFORCE["rule"], "level": 7}}
        refs.append(ingest(app, world["keys"][client], a).json()["ticket"])
    return refs


def _t(db, ref):
    db.rollback()
    return db.scalars(select(Ticket).where(Ticket.ref == ref)).one()


def test_cloture_en_lot_tracee_ticket_par_ticket(app, db, world):
    refs = _bruit(app, world, 3)
    a = login(app, db, "analyst_acme")
    assert a.post(URL, json={"refs": refs, "reason": "court"}).status_code == 422
    r = a.post(URL, json={"refs": [*refs, refs[0]], "reason": f"  {MOTIF} "}).json()
    assert r["done"] == 3 and all(x["ok"] for x in r["results"])
    for ref in refs:
        t = _t(db, ref)
        assert (t.verdict, t.status, t.rex_required, t.acquitted_by) == ("faux_positif", "faux_positif", False, "analyst_acme")
        assert t.closed_at is not None and t.closed_at == t.qualified_at
        e = db.scalars(select(AuditEntry).where(AuditEntry.object_id == ref, AuditEntry.actor == "analyst_acme")).all()
        assert [x.action for x in e] == ["ticket.motif_faux_positif"]
        assert e[0].details == {"motif": MOTIF, "verdict": "faux_positif", "statut_avant": "nouveau", "en_lot": 3}
        vus = {x.action: x.visible_client for x in db.scalars(select(TicketEvent).where(TicketEvent.ticket_id == t.id))}
        assert vus["statut"] is True and vus["motif_faux_positif"] is False
    assert MOTIF not in login(app, db, "client_acme").get(f"/api/v1/tickets/{refs[0]}").text
    assert db.scalars(select(InboxItem).where(InboxItem.kind == "incident_resolu")).first() is not None
    assert audit.verify_chain(db) == (True, None)
    # Déjà clos : refusé, sans effet
    r = a.post(URL, json={"refs": refs, "reason": MOTIF}).json()
    assert r["done"] == 0


def test_tickets_proteges_refuses_les_autres_clos(app, db, world):
    simple = _bruit(app, world, 1)[0]
    sensible = _bruit(app, world, 1, labels={"importance": "sensible"})[0]
    critique = ingest(app, world["keys"]["ACME"], ALERT_CRITICAL).json()["ticket"]
    autre = _bruit(app, world, 1, client="DELTA")[0]
    a = login(app, db, "analyst_acme")
    r = a.post(URL, json={"refs": [simple, sensible, critique, autre], "reason": MOTIF}).json()
    assert [x["ok"] for x in r["results"]] == [True, False, False, False]
    assert "protégé" in r["results"][1]["error"] and "protégé" in r["results"][2]["error"]
    assert "introuvable" in r["results"][3]["error"]
    assert [_t(db, x).status for x in (sensible, critique, autre)] == ["nouveau"] * 3


def test_ticket_en_reponse_ou_deja_qualifie_refuse(app, db, world):
    vrai, reponse = _bruit(app, world, 2)
    a = login(app, db, "analyst_acme")
    for ref in (vrai, reponse):
        a.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation"})
        a.post(f"/api/v1/tickets/{ref}/qualification", json={"verdict": "vrai_positif_avere", "dommages": "limites"})
    a.post(f"/api/v1/tickets/{reponse}/status", json={"status": "en_reponse"})
    r = a.post(URL, json={"refs": [vrai, reponse], "reason": MOTIF}).json()
    assert r["done"] == 0 and _t(db, vrai).verdict == "vrai_positif_avere"
    assert "autrement" in r["results"][0]["error"] and "réponse" in r["results"][1]["error"]


def test_client_et_admin_refuses(app, db, world):
    ref = _bruit(app, world, 1)[0]
    for compte in ("client_acme", "admin"):
        assert login(app, db, compte).post(URL, json={"refs": [ref], "reason": MOTIF}).status_code == 403
    assert _t(db, ref).status == "nouveau"
