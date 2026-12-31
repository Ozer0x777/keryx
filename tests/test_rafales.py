"""Garde-fou contre les rafales de tickets. [ADR-0048, section 16.1, décision 1 ; PDIS IV.2.3.g, IV.3.8.g]"""
import io
import json
import zipfile
from datetime import timedelta

from sqlalchemy import func, select

from keryx import astreinte, rafales, restitution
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


RIEN = {"items": [], "limites": [], "a_attribuer": {"nombre": 0, "graves": 0}}


def test_bandeau_de_l_equipe_du_client_seulement(app, db, world, settings):
    t = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    for i in range(20):
        ingest_alert(db, settings, t, _alerte(i), "test")
    db.commit()
    a = login(app, db, "analyst_acme")
    assert a.get("/api/v1/rafales").json() == RIEN
    ingest_alert(db, settings, t, _alerte(20), "test")
    db.commit()
    (r,) = a.get("/api/v1/rafales").json()["items"]
    assert (r["client"], r["rule_id"], r["tickets"]) == ("ACME", "100700", 21)
    assert login(app, db, "analyst_delta").get("/api/v1/rafales").json() == RIEN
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


def test_rafale_qui_dure_annoncee_de_nouveau_chaque_heure(app, db, world, settings, monkeypatch):
    """Le compte ne repasse jamais par le seuil quand le débit reste haut : l'annonce ne doit pas en dépendre."""
    t = _astreinte(db)
    debut = utcnow()
    for i in range(210):                                             # un ticket toutes les 20 s pendant 70 min
        quand = debut + timedelta(seconds=20 * i)
        for module in ("keryx.ingest", "keryx.audit"):
            monkeypatch.setattr(f"{module}.utcnow", lambda q=quand: q)
        ingest_alert(db, settings, t, _alerte(i), "test")
    db.commit()
    assert _compte(db, Notification.motif == "rafale") == 2
    assert _compte(db, Notification.motif == "astreinte") == rafales.SEUIL


def test_ticket_retenu_qui_devient_critique_appelle_l_astreinte(app, db, world, settings):
    t = _astreinte(db)
    for i in range(25):
        ingest_alert(db, settings, t, _alerte(i), "test")
    db.commit()
    avant = _compte(db, Notification.motif == "astreinte")
    r = ingest_alert(db, settings, t, {**_alerte(24, niveau=15), "id": "suite"}, "test")
    assert r.status == "merged" and r.ticket.astreinte_at is not None and [n.motif for n in r.notifications] == ["astreinte"]
    assert ingest_alert(db, settings, t, {**_alerte(24, niveau=16), "id": "suite2"}, "test").notifications == []     # une seule fois
    r2 = db.scalars(select(Ticket).where(Ticket.agent_id == "0023")).one()
    r2.acquitted_at = utcnow()                                       # pris en charge entre-temps : personne n'est rappelé
    db.flush()
    assert ingest_alert(db, settings, t, {**_alerte(23, niveau=15), "id": "suite3"}, "test").notifications == []
    db.commit()
    assert _compte(db, Notification.motif == "astreinte") == avant + 1


def test_identifiant_de_regle_inerte_dans_le_message(settings, db, world):
    t = _astreinte(db)
    m = astreinte.message_rafale(settings, t, Ticket(rule_id="<!channel> [clic](https://exemple.test)"), 21, 10)
    assert not set("<>[]()!") & set(m["subject"].replace("[Keryx]", "") + m["text"].replace("[Keryx]", "").split("https://")[0])


def test_rafale_et_contexte_absents_de_l_export_du_client_et_masques_a_l_admin(app, db, world, settings):
    """[PDIS IV.3.8.g ; ADR-0053]"""
    t = _astreinte(db)
    for i in range(22):
        ingest_alert(db, settings, t, _alerte(i), "test")
    db.commit()
    assert login(app, db, "analyst_acme").put("/api/v1/contexte/ACME", json={"markdown": "x", "version": 0}).status_code == 200
    sortie = io.BytesIO()
    restitution.export_client(db, settings, t, sortie)
    journal = json.loads(zipfile.ZipFile(sortie).read("journal-audit.json"))
    actions = {e["action"] for e in journal}
    assert "ticket.create" in actions and not {"rafale.detectee", "contexte.modifie"} & actions
    assert "retenue_rafale" not in json.dumps(journal)
    vue = login(app, db, "admin").get("/api/v1/audit/entries", params={"limit": 200})
    assert vue.status_code == 200 and "rafale.detectee" in vue.text
    assert all("ACME-" not in json.dumps(e["details"]) for e in vue.json()["items"] if e["action"] == "rafale.detectee")
