"""Boîte d'envoi des notifications (ADR-0041, version 0.17.0) : la transaction métier inscrit la notification au
registre sans rien envoyer ; l'envoi prend chaque ligne de façon atomique, hors transaction et hors verrou du journal
d'audit ; la tâche de relance reprend ce qu'un arrêt a laissé en route, avec un nombre maximal de prises.
[PDIS IV.2.3.a, b, g, h, j ; OWASP ASVS 5.0.0 15.4.2, 15.4.3, 16.5.2]"""
import threading
import time
from datetime import timedelta

import pytest
from sqlalchemy import select

from keryx import astreinte, audit, boite_envoi, notify
from keryx.api import create_app
from keryx.ids import utcnow
from keryx.ingest import ingest_alert
from keryx.models import AuditEntry, Notification, Tenant

from .conftest import ALERT_CRITICAL, ALERT_SSH_BRUTEFORCE, ingest, login, session_de_test
from .test_astreinte import FakeWebhook, _setup
from .test_notifications import FakeSMTP, _contacts


class Arret(BaseException):
    """Arrêt brutal du processus pendant un envoi : ni Exception ni résultat inscrit."""


@pytest.fixture
def smtp_app(settings, monkeypatch):
    FakeSMTP.sent, FakeSMTP.fail = [], False
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    settings.smtp_host = "smtp.example.eu"
    return create_app(settings)


@pytest.fixture
def hook(tmp_path, settings):
    d = tmp_path / "pki"
    d.mkdir()
    h = FakeWebhook(d)
    settings.astreinte_allow_loopback, settings.astreinte_ca_file = True, h.ca
    yield h
    h.stop()


def _sans_envoi_immediat(monkeypatch):
    """Le processus s'arrête juste après la validation de la transaction métier : l'envoi qui la suit n'a pas lieu."""
    for module in ("keryx.routes_ingestion", "keryx.routes_parc", "keryx.routes_regles"):
        monkeypatch.setattr(f"{module}.send_pending", lambda *a, **k: None)


def _relire(db, n):
    db.rollback()
    db.refresh(n)
    return n


def _audit(db, action):
    db.rollback()
    return db.scalars(select(AuditEntry).where(AuditEntry.action == action).order_by(AuditEntry.seq)).all()


def test_la_transaction_metier_inscrit_sans_envoyer(smtp_app, db, world, alert, settings):
    _contacts(db, world)
    factory = smtp_app.state.SessionLocal
    s = session_de_test(factory)
    try:
        tenant = s.get(Tenant, world["tenants"]["ACME"].id)
        res = ingest_alert(s, settings, tenant, alert(ALERT_SSH_BRUTEFORCE), actor="wazuh:test")
        ids = [n.id for n in res.notifications]
        s.commit()
    finally:
        s.close()
    rows = db.scalars(select(Notification)).all()
    assert len(rows) == 2 and {n.status for n in rows} == {"en_attente"} and all(n.pris_at is None for n in rows)
    assert FakeSMTP.sent == []                                   # rien n'est parti pendant la transaction métier
    notify.send_pending(factory, settings, ids)
    db.rollback()
    rows = db.scalars(select(Notification).execution_options(populate_existing=True)).all()
    assert {n.status for n in rows} == {"envoye"} and all(n.attempts == 1 and n.pris_at is None for n in rows)
    # Règle inchangée : la référence et un lien, rien sur l'incident [PDIS IV.2.3.g].
    texte = "".join(m["Subject"] + m.get_content() for m in FakeSMTP.sent).lower()
    assert "acme-1" in texte and "/tickets/acme-1" in texte
    assert not any(x in texte for x in ("brute", "sshd", "185.220", "srv-web", "root", "5712"))


def test_arret_avant_l_envoi_la_notification_est_reprise(smtp_app, db, world, alert, settings, monkeypatch):
    _contacts(db, world, emails=("rssi@acme.example",))
    _sans_envoi_immediat(monkeypatch)
    assert ingest(smtp_app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).status_code == 201
    n = db.scalars(select(Notification)).one()
    assert n.status == "en_attente" and FakeSMTP.sent == []
    factory = smtp_app.state.SessionLocal
    assert notify.retry_failed(factory, settings, now=utcnow() + timedelta(seconds=60)) == 0      # trop tôt
    assert notify.retry_failed(factory, settings, now=utcnow() + timedelta(minutes=3)) == 1
    assert _relire(db, n).status == "envoye" and n.attempts == 1 and len(FakeSMTP.sent) == 1
    assert notify.retry_failed(factory, settings, now=utcnow() + timedelta(days=2)) == 0          # une seule fois
    assert len(FakeSMTP.sent) == 1


def test_arret_pendant_l_envoi_la_notification_est_reprise(smtp_app, db, world, alert, settings, monkeypatch):
    _contacts(db, world, emails=("rssi@acme.example",))
    _sans_envoi_immediat(monkeypatch)
    ingest(smtp_app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    n = db.scalars(select(Notification)).one()
    factory = smtp_app.state.SessionLocal

    def coupe(*a, **k):
        raise Arret()
    with monkeypatch.context() as m:
        m.setattr(notify, "_send", coupe)
        with pytest.raises(Arret):
            notify.send_pending(factory, settings, [n.id])
    # La prise est validée avant l'envoi : la ligne dit « en_cours », avec sa date de prise.
    assert _relire(db, n).status == "en_cours" and n.attempts == 1 and n.pris_at is not None
    assert FakeSMTP.sent == []
    # Un second envoi immédiat ne la reprend pas (elle est peut-être encore en route), la relance non plus avant le délai.
    notify.send_pending(factory, settings, [n.id])
    assert notify.retry_failed(factory, settings, now=utcnow() + timedelta(minutes=4)) == 0
    assert FakeSMTP.sent == []
    assert notify.retry_failed(factory, settings, now=utcnow() + timedelta(minutes=6)) == 1
    assert _relire(db, n).status == "envoye" and n.attempts == 2 and n.pris_at is None
    assert len(FakeSMTP.sent) == 1
    assert [e.details["status"] for e in _audit(db, "notification.send")] == ["envoye"]


def test_nombre_maximal_de_prises_puis_echec(smtp_app, db, world, alert, settings, monkeypatch):
    _contacts(db, world, emails=("rssi@acme.example",))
    _sans_envoi_immediat(monkeypatch)
    ingest(smtp_app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    n = db.scalars(select(Notification)).one()
    factory = smtp_app.state.SessionLocal

    def coupe(*a, **k):
        raise Arret()
    monkeypatch.setattr(notify, "_send", coupe)
    with pytest.raises(Arret):
        notify.send_pending(factory, settings, [n.id])
    for essai in range(2, settings.notify_max_attempts + 1):       # chaque reprise s'arrête elle aussi pendant l'envoi
        with pytest.raises(Arret):
            notify.retry_failed(factory, settings, now=utcnow() + timedelta(minutes=6))
        assert _relire(db, n).status == "en_cours" and n.attempts == essai
    monkeypatch.undo()
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    assert notify.retry_failed(factory, settings, now=utcnow() + timedelta(minutes=6)) == 0
    assert _relire(db, n).status == "echec" and n.attempts == settings.notify_max_attempts and n.pris_at is None
    assert FakeSMTP.sent == []
    assert _audit(db, "notification.failed")[-1].details == {"error": "interrompu", "essais": settings.notify_max_attempts}
    assert notify.retry_failed(factory, settings, now=utcnow() + timedelta(days=2)) == 0          # plus jamais reprise


def test_double_prise_concurrente_un_seul_envoi(smtp_app, db, world, alert, settings, monkeypatch):
    _contacts(db, world)
    _sans_envoi_immediat(monkeypatch)
    ingest(smtp_app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    ids = [n.id for n in db.scalars(select(Notification))]
    assert len(ids) == 2
    factory = smtp_app.state.SessionLocal
    depart, erreurs = threading.Barrier(8), []

    def tache():
        try:
            depart.wait(timeout=10)
            notify.send_pending(factory, settings, ids)
        except Exception as exc:  # noqa: BLE001 - toute erreur d'un fil fait échouer le test
            erreurs.append(exc)
    fils = [threading.Thread(target=tache) for _ in range(8)]
    for f in fils:
        f.start()
    for f in fils:
        f.join(timeout=60)
    assert erreurs == [] and not any(f.is_alive() for f in fils)
    assert sorted(m["To"] for m in FakeSMTP.sent) == ["rssi@acme.example", "soc@acme.example"]     # un message chacun
    db.rollback()
    rows = db.scalars(select(Notification).execution_options(populate_existing=True)).all()
    assert all(n.status == "envoye" and n.attempts == 1 for n in rows)
    assert len(_audit(db, "notification.send")) == 2


def test_prise_atomique(smtp_app, db, world, alert, settings, monkeypatch):
    _contacts(db, world, emails=("rssi@acme.example",))
    _sans_envoi_immediat(monkeypatch)
    ingest(smtp_app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    n = db.scalars(select(Notification)).one()
    factory = smtp_app.state.SessionLocal
    assert boite_envoi.prendre(factory, n.id, canal=True) is None             # pas un message de canal
    prise = boite_envoi.prendre(factory, n.id, canal=False)
    assert prise is not None and prise.essai == 1 and prise.recipient == "rssi@acme.example"
    assert boite_envoi.prendre(factory, n.id, canal=False) is None            # déjà prise
    # Reprise d'une prise abandonnée : seulement avec le nombre de prises lu ; une seule tâche l'obtient.
    assert boite_envoi.prendre(factory, n.id, canal=False, depuis="en_cours", essais_vus=0) is None
    reprise = boite_envoi.prendre(factory, n.id, canal=False, depuis="en_cours", essais_vus=1)
    assert reprise is not None and reprise.essai == 2
    assert boite_envoi.prendre(factory, n.id, canal=False, depuis="en_cours", essais_vus=1) is None
    # Le résultat de la première prise, arrivé trop tard, ne touche pas la ligne ; celui de la reprise l'emporte.
    s = session_de_test(factory)
    try:
        assert boite_envoi.rendre(s, prise, "echec") is False
        assert boite_envoi.rendre(s, reprise, "envoye") is True
        s.commit()
    finally:
        s.close()
    assert _relire(db, n).status == "envoye" and n.attempts == 2 and n.pris_at is None


def test_relais_smtp_lent_ne_bloque_pas_les_ecritures(smtp_app, db, world, alert, settings, monkeypatch):
    """Avant la boîte d'envoi, l'envoi se faisait transaction ouverte et verrou du journal d'audit tenu : toute
    écriture attendait la réponse du relais."""
    _contacts(db, world, emails=("rssi@acme.example",))
    _sans_envoi_immediat(monkeypatch)
    ingest(smtp_app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    n = db.scalars(select(Notification)).one()
    factory = smtp_app.state.SessionLocal
    analyste = login(smtp_app, db, "analyst_acme")
    entre, repond = threading.Event(), threading.Event()

    class RelaisLent(FakeSMTP):
        def send_message(self, msg):
            entre.set()
            assert repond.wait(timeout=60), "le test n'a pas libéré le relais"
            super().send_message(msg)
    monkeypatch.setattr(notify.smtplib, "SMTP", RelaisLent)
    envoi = threading.Thread(target=notify.send_pending, args=(factory, settings, [n.id]))
    envoi.start()
    try:
        assert entre.wait(timeout=20)
        debut = time.monotonic()
        s = session_de_test(factory)
        try:
            audit.record(s, "essai", "essai.ecriture", None, None, None, {})     # écriture sous le verrou du journal
            s.commit()
        finally:
            s.close()
        r = analyste.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Écriture pendant l'envoi.</p>"})
        duree = time.monotonic() - debut
        assert r.status_code == 201, r.text
        assert envoi.is_alive() and FakeSMTP.sent == []          # le relais n'a toujours pas répondu
        assert duree < 5, f"écritures retenues {duree:.1f} s par le relais"
        assert _relire(db, n).status == "en_cours"
    finally:
        repond.set()
        envoi.join(timeout=30)
    assert _relire(db, n).status == "envoye" and len(FakeSMTP.sent) == 1


def test_webhook_lent_ne_bloque_pas_les_ecritures(app, db, world, alert, hook, settings, monkeypatch):
    _setup(app, db, hook)
    _sans_envoi_immediat(monkeypatch)
    ingest(app, world["keys"]["ACME"], alert(ALERT_CRITICAL))
    n = db.scalars(select(Notification).where(Notification.motif == "astreinte")).one()
    assert n.status == "en_attente"
    factory = app.state.SessionLocal
    entre, repond = threading.Event(), threading.Event()
    vrai = astreinte.deliver

    def lent(*a, **k):
        entre.set()
        assert repond.wait(timeout=60), "le test n'a pas libéré le service"
        return vrai(*a, **k)
    monkeypatch.setattr(astreinte, "deliver", lent)
    envoi = threading.Thread(target=astreinte.send_pending, args=(factory, settings, [n.id]))
    envoi.start()
    try:
        assert entre.wait(timeout=20)
        debut = time.monotonic()
        s = session_de_test(factory)
        try:
            audit.record(s, "essai", "essai.ecriture", None, None, None, {})
            s.commit()
        finally:
            s.close()
        assert time.monotonic() - debut < 5 and envoi.is_alive() and hook.requests == []
    finally:
        repond.set()
        envoi.join(timeout=30)
    assert _relire(db, n).status == "envoye" and n.http_status == 200 and len(hook.requests) == 1


def test_astreinte_message_repris_apres_un_arret(app, db, world, alert, hook, settings, monkeypatch):
    _setup(app, db, hook)
    _sans_envoi_immediat(monkeypatch)
    ingest(app, world["keys"]["ACME"], alert(ALERT_CRITICAL))
    n = db.scalars(select(Notification).where(Notification.motif == "astreinte")).one()
    factory = app.state.SessionLocal
    # Arrêt avant l'envoi : repris après le délai d'attente.
    assert astreinte.tick(factory, settings, now=utcnow() + timedelta(seconds=60))["reprises"] == 0
    assert astreinte.tick(factory, settings, now=utcnow() + timedelta(minutes=3))["reprises"] == 1
    assert _relire(db, n).status == "envoye" and n.attempts == 1 and len(hook.requests) == 1
    # Arrêt pendant l'envoi d'un autre message : la prise abandonnée est reprise après son délai.
    autre = alert(ALERT_CRITICAL)
    autre["id"], autre["rule"]["id"], autre["agent"]["name"] = "1732111080.10", "100901", "srv-files-03"
    assert ingest(app, world["keys"]["ACME"], autre).status_code == 201
    db.rollback()
    autres = [x for x in db.scalars(select(Notification).where(Notification.motif == "astreinte")) if x.id != n.id]
    assert len(autres) == 1
    m = autres[0]
    assert boite_envoi.prendre(factory, m.id, canal=True) is not None
    assert astreinte.tick(factory, settings, now=utcnow() + timedelta(minutes=4))["reprises"] == 0
    out = astreinte.tick(factory, settings, now=utcnow() + timedelta(minutes=6))
    assert out["reprises"] == 1 and out["relances"] == 0
    assert _relire(db, m).status == "envoye" and m.attempts == 2 and len(hook.requests) == 2
    # Prise abandonnée le nombre maximal de fois : échec inscrit, sans nouvel envoi.
    s = session_de_test(factory)
    try:
        s.execute(Notification.__table__.update().where(Notification.id == m.id)
                  .values(status="en_cours", attempts=astreinte.MAX_ATTEMPTS, pris_at=utcnow() - timedelta(hours=1)))
        s.commit()
    finally:
        s.close()
    assert astreinte.tick(factory, settings, now=utcnow())["reprises"] == 0
    assert _relire(db, m).status == "echec" and len(hook.requests) == 2
    assert _audit(db, "astreinte.envoi")[-1].details["erreur"] == "interrompu"


def test_sans_relais_smtp_la_ligne_oubliee_finit_au_registre(app, db, world, alert, settings, monkeypatch):
    _contacts(db, world, emails=("rssi@acme.example",))
    _sans_envoi_immediat(monkeypatch)
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    n = db.scalars(select(Notification)).one()
    assert n.status == "en_attente"
    assert notify.retry_failed(app.state.SessionLocal, settings, now=utcnow() + timedelta(minutes=3)) == 1
    assert _relire(db, n).status == "non_envoye_smtp_absent" and n.attempts == 0


def test_etat_du_systeme_compte_les_notifications_en_souffrance(smtp_app, db, world, alert, monkeypatch):
    _contacts(db, world)
    _sans_envoi_immediat(monkeypatch)
    ingest(smtp_app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    admin = login(smtp_app, db, "admin")
    assert admin.get("/api/v1/admin/system").json()["notifications_en_souffrance"] == 0       # elles viennent d'arriver
    a, b = db.scalars(select(Notification).order_by(Notification.recipient)).all()
    a.ts = utcnow() - timedelta(minutes=11)                                        # jamais prise
    b.status, b.pris_at = "en_cours", utcnow() - timedelta(minutes=11)             # prise, sans résultat
    db.commit()
    assert admin.get("/api/v1/admin/system").json()["notifications_en_souffrance"] == 2
    b.pris_at = utcnow() - timedelta(minutes=1)                                    # reprise il y a une minute
    db.commit()
    assert admin.get("/api/v1/admin/system").json()["notifications_en_souffrance"] == 1
