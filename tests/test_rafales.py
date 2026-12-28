"""Garde-fou contre les rafales de tickets. [ADR-0048, section 16.1, décision 1 ; PDIS IV.2.3.g, IV.3.8.g]"""
import json
from datetime import timedelta

from sqlalchemy import func, select

from keryx import rafales
from keryx.ids import utcnow
from keryx.ingest import ingest_alert
from keryx.models import AuditEntry, Notification, OnCallChannel, Tenant, Ticket
from keryx.security import SecretBox

from .conftest import SECRET_KEY, login


def _alerte(i, regle="100700", niveau=10, importance=None):
    agent = {"id": f"{i:04d}", "name": f"srv-{i}", "ip": "10.0.0.1"}
    if importance:
        agent["labels"] = {"importance": importance}
    return {"id": f"{regle}-{i}", "timestamp": utcnow().strftime("%Y-%m-%dT%H:%M:%S.000+0000"), "agent": agent,
            "rule": {"id": regle, "level": niveau, "description": "Rafale d'essai", "groups": ["t"]}, "full_log": "x"}


def _astreinte(db):
    t = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    c = OnCallChannel(name="Équipe", kind="email", target_enc="", target_label="soc@example.test", active=True)
    db.add(c)
    db.flush()
    c.target_enc = SecretBox(SECRET_KEY).encrypt("soc@example.test", f"canal:{c.id}")
    t.astreinte_active, t.astreinte_canal_id = True, c.id
    t.astreinte_criticites = ["Moyenne", "Élevée", "Critique"]
    t.contact_emails = ["rssi@example.test"]
    db.commit()
    return t


def _compte(db, *cond):
    return db.scalar(select(func.count()).select_from(Notification).where(*cond))


def test_un_seul_message_a_l_equipe_et_rien_de_change_pour_le_client(app, db, world, settings):
    t = _astreinte(db)
    for i in range(30):
        ingest_alert(db, settings, t, _alerte(i), "test")
    db.commit()
    assert db.scalar(select(func.count()).select_from(Ticket)) == 30                       # aucun ticket perdu
    assert _compte(db, Notification.recipient == "rssi@example.test") == 30                # client : comme avant
    assert _compte(db, Notification.motif == "astreinte") == rafales.SEUIL
    n = db.scalars(select(Notification).where(Notification.motif == "rafale")).one()
    msg = json.loads(n.content)
    assert msg["data"]["tickets"] == 21 and "client=ACME&regle=100700" in msg["data"]["url"] and n.ticket_id is None
    # Un ticket protégé prévient toujours l'astreinte ; une autre règle n'est pas concernée.
    ingest_alert(db, settings, t, _alerte(90, niveau=12), "test")
    ingest_alert(db, settings, t, _alerte(91, importance="vital"), "test")
    ingest_alert(db, settings, t, _alerte(92, regle="100701"), "test")
    db.commit()
    assert _compte(db, Notification.motif == "astreinte") == rafales.SEUIL + 3
    assert _compte(db, Notification.motif == "rafale") == 1
    assert db.scalar(select(func.count()).select_from(AuditEntry).where(AuditEntry.action == "rafale.detectee")) == 1


def test_pas_de_second_message_quand_le_compte_oscille(app, db, world, settings):
    t = _astreinte(db)
    for i in range(21):
        ingest_alert(db, settings, t, _alerte(i), "test")
    db.scalars(select(Ticket).order_by(Ticket.seq)).first().created_at = utcnow() - timedelta(minutes=30)
    db.flush()
    ingest_alert(db, settings, t, _alerte(50), "test")          # de nouveau 21 dans la fenêtre
    db.commit()
    assert _compte(db, Notification.motif == "rafale") == 1


def test_bandeau_de_l_equipe_du_client_seulement(app, db, world, settings):
    t = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    for i in range(20):
        ingest_alert(db, settings, t, _alerte(i), "test")
    db.commit()
    a = login(app, db, "analyst_acme")
    assert a.get("/api/v1/rafales").json() == {"items": []}
    ingest_alert(db, settings, t, _alerte(20), "test")
    db.commit()
    (r,) = a.get("/api/v1/rafales").json()["items"]
    assert (r["client"], r["rule_id"], r["tickets"]) == ("ACME", "100700", 21)
    assert login(app, db, "analyst_delta").get("/api/v1/rafales").json() == {"items": []}
    for qui in ("client_acme", "admin"):
        assert login(app, db, qui).get("/api/v1/rafales").status_code == 403


def test_decoupage_des_rafales():
    t0 = utcnow().replace(microsecond=0)
    serie = [t0 + timedelta(seconds=10 * i) for i in range(30)]
    lent = [t0 + timedelta(hours=5, minutes=i) for i in range(60)]              # un par minute : jamais une rafale
    encore = [t0 + timedelta(days=1, seconds=i) for i in range(21)]
    out = rafales.decouper(encore + lent + serie)
    assert [(x["debut"], x["tickets"]) for x in out] == [(serie[0], 30), (encore[0], 21)]
    assert rafales.decouper([]) == [] and rafales.decouper(serie[:20]) == []
