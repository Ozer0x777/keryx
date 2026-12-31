"""Compte retiré d'un client (ou déplacé, ou changé de nature) par l'Admin : il n'apprend plus rien des tickets de ce
client [PDIS IV.3.8.g ; PRIS IV.3.d ; ISO/IEC 27002:2022 5.18]. Ses tickets ouverts sont désaffectés (registre du
ticket et journal d'audit), sa cloche est vidée de ce qui porte sur eux, et plus rien ne lui est signalé ensuite :
échéance dépassée, réponse du client, décision d'une mesure. Keryx n'adresse aucun courriel nominatif à l'équipe ;
on vérifie tout de même qu'aucune notification par courriel n'est créée."""
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from keryx.ids import utcnow
from keryx.models import AuditEntry, InboxItem, Notification, Ticket, TicketEvent, User

from .conftest import ALERT_CRITICAL, ALERT_SSH_BRUTEFORCE, ingest, login


def _cloche(db, username):
    db.rollback()
    u = db.scalars(select(User).where(User.username == username)).one()
    return sorted((i.kind, i.ticket_ref) for i in db.scalars(select(InboxItem).where(InboxItem.user_id == u.id)))


def _preparer(app, db, world, alert, compte, collegue):
    """ACME-1 et DELTA-1 affectés au compte par son collègue, une mesure proposée, une mention et une réponse du client."""
    assert ingest(app, world["keys"]["ACME"], alert(ALERT_CRITICAL)).json()["ticket"] == "ACME-1"
    assert ingest(app, world["keys"]["DELTA"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"] == "DELTA-1"
    c, client = login(app, db, collegue), login(app, db, "client_acme")
    assert c.post("/api/v1/tickets/ACME-1/assign", json={"username": compte}).status_code == 200
    r = c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": f"<p>@{compte} à regarder</p>", "visible_client": False})
    assert r.status_code == 201, r.text
    r = c.post("/api/v1/tickets/ACME-1/mesures", json={"type": "endiguement", "libelle": "Isoler le serveur de fichiers"})
    assert r.status_code == 201, r.text
    assert client.post("/api/v1/tickets/ACME-1/etat-client", json={"etat": "en_cours"}).status_code == 200
    return client, r.json()["mesures"][0]["id"]


def _le_client_agit(db, client, mesure_id):
    """Réponse du client (état, commentaire), décision de la mesure, puis échéance dépassée."""
    assert client.post("/api/v1/tickets/ACME-1/etat-client", json={"etat": "traite"}).status_code == 200
    assert client.patch(f"/api/v1/tickets/ACME-1/mesures/{mesure_id}", json={"etat": "acceptee"}).status_code == 200
    assert client.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>réponse du client</p>"}).status_code == 201
    db.rollback()
    for t in db.scalars(select(Ticket)).all():
        t.created_at = utcnow() - timedelta(days=60)
    db.commit()


@pytest.mark.parametrize("compte,collegue,reste", [("analyst_acme", "manager", ["DELTA"]),
                                                   ("manager", "analyst_acme", ["DELTA"])])
def test_compte_retire_du_client(app, db, world, alert, compte, collegue, reste):
    client, mesure_id = _preparer(app, db, world, alert, compte, collegue)
    if compte == "manager":   # un ticket d'un client qu'il garde : rien n'y change
        assert login(app, db, "analyst_delta").post("/api/v1/tickets/DELTA-1/assign", json={"username": compte}).status_code == 200
    avant = _cloche(db, compte)
    assert {("assignation", "ACME-1"), ("mention", "ACME-1"), ("reponse_client", "ACME-1")} <= set(avant)
    admin = login(app, db, "admin")
    r = admin.patch(f"/api/v1/admin/users/{compte}", json={"clients": reste})
    assert r.status_code == 200 and r.json()["clients"] == reste, r.text
    # Ticket désaffecté, événement au registre du ticket, entrée au journal rattachée au client du ticket.
    db.rollback()
    t = db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    assert t.assignee_id is None
    ev = db.scalars(select(TicketEvent).where(TicketEvent.ticket_id == t.id, TicketEvent.action == "affectation")
                    .order_by(TicketEvent.id.desc())).first()
    assert ev.actor == "admin" and ev.details == {"assignee": None, "avant": compte, "motif": "retrait_du_client"}
    assert not ev.visible_client
    e = db.scalars(select(AuditEntry).where(AuditEntry.action == "ticket.affectation", AuditEntry.object_id == "ACME-1")
                   .order_by(AuditEntry.seq.desc())).first()
    assert e.actor == "admin" and e.tenant_id == world["tenants"]["ACME"].id and e.details["avant"] == compte
    maj = db.scalars(select(AuditEntry).where(AuditEntry.action == "user.update").order_by(AuditEntry.seq.desc())).first()
    assert maj.details["tickets_desaffectes"] == 1 and maj.details["cloche_retiree"] == len([x for x in avant if x[1] == "ACME-1"])
    # Les éléments antérieurs ont quitté sa cloche ; ceux du client qu'il garde y restent, son ticket aussi.
    assert _cloche(db, compte) == [x for x in avant if x[1] != "ACME-1"]
    if compte == "manager":
        assert ("assignation", "DELTA-1") in _cloche(db, compte)
        assert db.scalars(select(Ticket).where(Ticket.ref == "DELTA-1")).one().assignee_id is not None
    # Ensuite : le client répond, décide la mesure, l'échéance passe. Rien pour le compte retiré, ni cloche ni courriel.
    courriels = db.scalar(select(func.count()).select_from(Notification))
    _le_client_agit(db, client, mesure_id)
    a = login(app, db, compte)
    assert a.get("/api/v1/tickets/ACME-1").status_code == 404
    assert "ACME-1" not in a.get("/api/v1/notifications").text
    assert a.get("/api/v1/notifications/count").json()["unread"] == len([x for x in avant if x[1] != "ACME-1"])
    # manager : la seule échéance dépassée est celle de DELTA-1, qu'il suit toujours
    assert a.get("/api/v1/notifications").json()["en_retard"] == (1 if compte == "manager" else 0)
    assert a.get("/api/v1/tickets", params={"assignee": "me"}).json()["total"] == (1 if compte == "manager" else 0)
    assert all(ref != "ACME-1" for _, ref in _cloche(db, compte))
    assert db.scalar(select(func.count()).select_from(Notification)) == courriels
    # La réponse du client n'est pas perdue : elle atteint l'équipe restante du client.
    assert [k for k, ref in _cloche(db, collegue) if ref == "ACME-1"].count("reponse_client") == 3


def test_ticket_reste_affecte_a_un_compte_retire(app, db, world, alert):
    """État hérité d'une version antérieure : le ticket est encore affecté à un compte qui n'a plus le client. Le
    contrôle des destinataires suffit, sans compter sur la désaffectation."""
    client, mesure_id = _preparer(app, db, world, alert, "analyst_acme", "manager")
    assert login(app, db, "admin").patch("/api/v1/admin/users/analyst_acme", json={"clients": ["DELTA"]}).status_code == 200
    db.rollback()
    t = db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    t.assignee_id = world["users"]["analyst_acme"].id
    db.commit()
    _le_client_agit(db, client, mesure_id)
    a = login(app, db, "analyst_acme")
    assert a.get("/api/v1/notifications").json() == {"unread": 0, "total": 0, "en_retard": 0, "items": []}
    assert a.get("/api/v1/notifications/count").json()["unread"] == 0
    assert _cloche(db, "analyst_acme") == []
    assert [k for k, _ in _cloche(db, "manager")].count("reponse_client") == 3     # repli sur l'équipe du client
    # Une mention ne l'atteint plus non plus.
    r = login(app, db, "manager").post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>@analyst_acme ?</p>"})
    assert r.status_code == 201 and _cloche(db, "analyst_acme") == []


def test_compte_client_deplace_vers_un_autre_client(app, db, world, alert):
    _preparer(app, db, world, alert, "analyst_acme", "manager")
    m = login(app, db, "manager")
    assert m.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Où en êtes-vous ?</p>", "visible_client": True}).status_code == 201
    assert {("decision_attendue", "ACME-1"), ("reponse_soc", "ACME-1")} <= set(_cloche(db, "client_acme"))
    r = login(app, db, "admin").patch("/api/v1/admin/users/client_acme", json={"clients": ["DELTA"]})
    assert r.status_code == 200 and r.json()["clients"] == ["DELTA"]
    assert _cloche(db, "client_acme") == []
    db.rollback()
    maj = db.scalars(select(AuditEntry).where(AuditEntry.action == "user.update").order_by(AuditEntry.seq.desc())).first()
    assert maj.details["cloche_retiree"] >= 2 and "tickets_desaffectes" not in maj.details
    # La suite du ticket ACME ne lui parvient plus ; celle de son nouveau client, si.
    assert m.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Relance</p>", "visible_client": True}).status_code == 201
    assert m.post("/api/v1/tickets/DELTA-1/comments", json={"body_html": "<p>Bonjour</p>", "visible_client": True}).status_code == 201
    assert _cloche(db, "client_acme") == [("reponse_soc", "DELTA-1")]
    c = login(app, db, "client_acme")
    assert c.get("/api/v1/tickets/ACME-1").status_code == 404 and "ACME-1" not in c.get("/api/v1/notifications").text


def test_analyste_devenu_compte_client(app, db, world, alert):
    """Changement de nature du compte, sans changement de client : il n'est plus assignable et sa cloche d'équipe
    (mentions internes, réponses du client) ne le suit pas."""
    _preparer(app, db, world, alert, "analyst_acme", "manager")
    r = login(app, db, "admin").patch("/api/v1/admin/users/analyst_acme", json={"role": "client"})
    assert r.status_code == 200 and r.json()["role"] == "client", r.text
    db.rollback()
    assert db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one().assignee_id is None
    assert _cloche(db, "analyst_acme") == []


def test_clients_ajoutes_ou_inchanges_ne_retirent_rien(app, db, world, alert):
    _preparer(app, db, world, alert, "analyst_acme", "manager")
    avant = _cloche(db, "analyst_acme")
    admin = login(app, db, "admin")
    assert admin.patch("/api/v1/admin/users/analyst_acme", json={"clients": ["ACME", "DELTA"]}).status_code == 200
    assert admin.patch("/api/v1/admin/users/analyst_acme", json={"role": "manager"}).status_code == 200
    db.rollback()
    assert db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one().assignee_id == world["users"]["analyst_acme"].id
    assert _cloche(db, "analyst_acme") == avant
