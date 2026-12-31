"""« À approfondir » : un ticket que personne n'a tranché reste ouvert, visible de l'équipe et muet pour le client.
[ADR-0055 ; PDIS IV.2.1.q qualification avant réponse, IV.3.8.g cloisonnement]"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from keryx import regles
from keryx.models import Tenant, Ticket, TicketEvent

from .conftest import ALERT_SSH_BRUTEFORCE, ingest, login

NOTE = "Processus inconnu, hash absent des bases. Accès au poste demandé."


def _t(db, ref):
    db.rollback()
    return db.scalars(select(Ticket).where(Ticket.ref == ref)).one()


def _ouvrir(app, world, client="ACME"):
    return ingest(app, world["keys"][client], ALERT_SSH_BRUTEFORCE).json()["ticket"]


def _demander(c, ref, note=NOTE, **autres):
    return c.post(f"/api/v1/tickets/{ref}/qualification", json={"verdict": "a_approfondir", "note": note, **autres})


def test_note_obligatoire_ticket_ouvert_sans_verdict(app, db, world):
    ref = _ouvrir(app, world)
    a = login(app, db, "analyst_acme")
    assert _demander(a, ref, note="  court  ").status_code == 422
    assert a.post(f"/api/v1/tickets/{ref}/qualification", json={"verdict": "a_approfondir"}).status_code == 422
    assert _t(db, ref).status == "nouveau"
    r = _demander(a, ref, dommages="limites")
    assert r.status_code == 200 and r.json()["a_approfondir"] is True and r.json()["verdict"] is None
    t = _t(db, ref)
    assert (t.verdict, t.status, t.qualified_at, t.closed_at) == (None, "en_evaluation", None, None)
    assert (t.approfondir_par, t.approfondir_note, t.acquitted_by) == ("analyst_acme", NOTE, "analyst_acme")
    fiche = a.get(f"/api/v1/tickets/{ref}").json()
    assert fiche["approfondir"]["note"] == NOTE and fiche["a_approfondir"] is True
    assert fiche["due_qualification"] is not None                 # l'échéance court toujours
    # Régler les dommages ensuite n'arrête pas l'échéance
    a.post(f"/api/v1/tickets/{ref}/qualification", json={"dommages": "graves"})
    assert _t(db, ref).qualified_at is None and _t(db, ref).approfondir_note == NOTE


def test_ni_reponse_ni_cloture_sans_vrai_verdict(app, db, world):
    ref = _ouvrir(app, world)
    a = login(app, db, "analyst_acme")
    _demander(a, ref)
    for statut in ("en_reponse", "faux_positif"):
        assert a.post(f"/api/v1/tickets/{ref}/status", json={"status": statut, "reason": NOTE}).status_code == 409
    lot = a.post("/api/v1/tickets/bulk-false-positive", json={"refs": [ref], "reason": NOTE}).json()
    assert lot["done"] == 0
    r = a.post(f"/api/v1/tickets/{ref}/qualification", json={"verdict": "vrai_positif_non_avere"})
    assert r.json()["a_approfondir"] is False
    t = _t(db, ref)
    assert t.verdict == "vrai_positif_non_avere" and t.qualified_at is not None
    assert (t.approfondir_at, t.approfondir_par, t.approfondir_note) == (None, None, None)
    # Demandé après un verdict : le verdict est retiré, l'échéance repart. La note du premier passage reste au registre.
    _demander(a, ref, note="Le client conteste, à revoir.")
    t = _t(db, ref)
    assert t.verdict is None and t.qualified_at is None
    notes = [e.details["note"] for e in db.scalars(select(TicketEvent).where(TicketEvent.ticket_id == t.id,
             TicketEvent.action == "qualification").order_by(TicketEvent.ts)) if "note" in e.details]
    assert notes == [NOTE, "Le client conteste, à revoir."]
    assert a.post(f"/api/v1/tickets/{ref}/qualification", json={"verdict": "vrai_positif_avere"}).status_code == 200
    a.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_reponse"})
    assert _demander(a, ref).status_code == 409                   # hors de la phase d'évaluation


def test_file_filtre_et_compteurs(app, db, world):
    ref = _ouvrir(app, world)
    a = login(app, db, "analyst_acme")
    n = lambda: {k: a.get("/api/v1/tickets/counts").json()[k] for k in ("a_approfondir", "a_qualifier")}  # noqa: E731
    refs = lambda v: [t["ref"] for t in a.get("/api/v1/tickets", params={"approfondir": v}).json()["items"]]  # noqa: E731
    assert n() == {"a_approfondir": 0, "a_qualifier": 1} and refs("non") == [ref]
    _demander(a, ref)
    assert n() == {"a_approfondir": 1, "a_qualifier": 0} and refs("oui") == [ref] and refs("non") == []
    assert a.get("/api/v1/tickets", params={"approfondir": "x"}).status_code == 422
    # Un autre client ne voit rien de nouveau
    d = login(app, db, "analyst_delta")
    assert d.get("/api/v1/tickets", params={"approfondir": "oui"}).json()["items"] == []
    assert d.get("/api/v1/tickets/counts").json()["a_approfondir"] == 0
    assert _demander(d, ref).status_code == 404


def test_le_client_voit_en_evaluation_et_rien_d_autre(app, db, world):
    ref = _ouvrir(app, world)
    _demander(login(app, db, "analyst_acme"), ref)
    c = login(app, db, "client_acme")
    fiche = c.get(f"/api/v1/tickets/{ref}")
    assert fiche.json()["status"] == "en_evaluation" and fiche.json()["verdict"] is None
    for texte in (fiche.text, c.get("/api/v1/tickets").text):
        assert "approfondir" not in texte and NOTE not in texte
    assert [e["action"] for e in fiche.json()["events"]].count("statut") == 1
    assert c.get("/api/v1/tickets", params={"approfondir": "oui"}).status_code == 403
    assert _demander(c, ref).status_code == 403


def test_ne_compte_ni_comme_faux_ni_comme_vrai_positif(app, db, world):
    ref = _ouvrir(app, world)
    _demander(login(app, db, "analyst_acme"), ref)
    db.rollback()
    acme = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    fin = datetime.now(timezone.utc) + timedelta(hours=1)
    x = regles.indicateurs(db, {acme.id: acme}, fin - timedelta(days=2), fin)[(acme.id, "5712")]
    assert (x["qualifies"], x["faux_positifs"], x["vrais_positifs"], x["non_qualifies"], x["taux_fp"]) == (0, 0, 0, 1, None)
