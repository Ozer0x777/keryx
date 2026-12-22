"""Exception appliquée par Keryx à l'ingestion (ADR-0040, lot 6 ; PDIS IV.2.1.aa, IV.3.8.g) : alerte écartée mais
gardée, jamais une Élevée ou une Critique, fin obligatoire de 90 jours au plus, prolongation par un manager, ticket
ouvert à partir d'une alerte écartée, cloisonnement, rétention et destruction avec le client."""
from datetime import timedelta
from types import SimpleNamespace as N

from sqlalchemy import func, select

from keryx import reglages, restitution, retention
from keryx.ids import utcnow
from keryx.models import AlerteEcartee, AuditEntry, Notification, Reglage, Tenant, Ticket

from .conftest import ingest, login
from .test_reglages import _alerte, _creer, _statut, _tickets


def _keryx(a, m, agents=("srv-002",), jours=30, **champs):
    r = _creer(a, application="keryx", definition={"agents": list(agents)}, **champs)
    assert r.status_code == 201, r.text
    ref = r.json()["ref"]
    assert _statut(a, ref, "propose").status_code == 200
    assert _statut(m, ref, "valide").status_code == 200
    assert _statut(a, ref, "deploye").status_code == 409                 # durée de mise en service exigée
    assert _statut(a, ref, "deploye", fin_jours=reglages.FIN_MAX_J + 1).status_code == 422
    d = _statut(a, ref, "deploye", fin_jours=jours)
    assert d.status_code == 200, d.text
    return d.json()


def _envoi(app, world, alert, n, agent="002", client="ACME", level=None):
    a = _alerte(alert, n, agent=agent)
    if level:
        a["rule"]["level"] = level
    return ingest(app, world["keys"][client], a)


def test_correspondance():
    r = N(definition={"agents": ["web01"], "ips": ["10.0.0.0/24"], "champs": [{"nom": "data.win.user", "valeur": "svc"}]})
    base = {"agent": {"name": "web01"}, "data": {"srcip": "10.0.0.7", "win": {"user": "svc"}}}
    assert reglages.correspond(r, base)
    assert not reglages.correspond(r, {**base, "agent": {"name": "web02"}})
    assert not reglages.correspond(r, {**base, "data": {"srcip": "10.0.1.7", "win": {"user": "svc"}}})
    assert not reglages.correspond(r, {**base, "data": {"srcip": "pas une ip", "win": {"user": "svc"}}})
    assert not reglages.correspond(r, {**base, "data": {"srcip": "10.0.0.7", "win": {"user": "svc2"}}})
    assert not reglages.correspond(r, {**base, "data": {"srcip": "10.0.0.7", "win": {"user": {"x": 1}}}})
    assert reglages.correspond(N(definition={"champs": [{"nom": "data.id", "valeur": "4625"}]}), {"data": {"id": 4625}})
    assert not reglages.correspond(N(definition={}), base)                  # sans critère : jamais


def test_alerte_ecartee_mais_gardee(app, db, world, alert):
    _tickets(app, world, alert, n=1)                                         # srv-001 : la règle est au catalogue
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    v = _keryx(a, m)
    assert v["actif_keryx"] and v["fin_at"] and v["application"] == "keryx"
    assert v["historique"][-1]["details"]["fin"] == v["fin_at"]
    db.rollback()
    tickets_avant = db.scalar(select(func.count()).select_from(Ticket))
    notifs_avant = db.scalar(select(func.count()).select_from(Notification))
    r = _envoi(app, world, alert, 10)
    assert r.status_code == 202 and r.json() == {"status": "ecartee", "reglage": "ACME-R1"}
    assert _envoi(app, world, alert, 10).json()["status"] == "ecartee"     # même alerte rejouée : une seule ligne
    db.rollback()
    assert db.scalar(select(func.count()).select_from(Ticket)) == tickets_avant
    assert db.scalar(select(func.count()).select_from(Notification)) == notifs_avant
    e = db.scalars(select(AlerteEcartee)).one()
    assert e.agent_name == "srv-002" and e.criticite == "Moyenne" and '"srv-002"' in e.payload
    assert db.scalars(select(AuditEntry).where(AuditEntry.action == "reglage.alerte_ecartee")).one().details["alert_sha256"] == e.sha256
    # Un autre agent, ou une alerte Élevée du même agent : ticket comme d'habitude.
    assert _envoi(app, world, alert, 11, agent="003").status_code in (200, 201)
    haute = _envoi(app, world, alert, 12, level=12)
    assert haute.status_code == 201 and haute.json()["ticket"]
    # Fiche, liste et consultation de l'alerte écartée.
    f = a.get("/api/v1/reglages/ACME-R1").json()
    assert f["ecartees"] == 1
    assert a.get("/api/v1/reglages", params={"statut": "deploye"}).json()["items"][0]["ecartees"] == 1
    lst = a.get("/api/v1/reglages/ACME-R1/ecartees").json()
    assert lst["total"] == 1 and lst["items"][0]["agent"] == "srv-002" and lst["items"][0]["ticket"] is None
    ident = lst["items"][0]["id"]
    assert a.get(f"/api/v1/alertes-ecartees/{ident}").json()["alerte"]["agent"]["name"] == "srv-002"
    # L'équipe en fait un ticket : il passe par l'ingestion habituelle, sans les exceptions.
    t = a.post(f"/api/v1/alertes-ecartees/{ident}/ticket")
    assert t.status_code == 201, t.text
    assert a.post(f"/api/v1/alertes-ecartees/{ident}/ticket").status_code == 409
    assert a.get("/api/v1/reglages/ACME-R1/ecartees").json()["items"][0]["ticket"] == t.json()["ticket"]
    assert a.get("/api/v1/reglages/ACME-R1").json()["historique"][-1]["action"] == "alerte_ticket"
    # Ni règle Wazuh ni fichier : l'exception vit dans Keryx.
    assert not a.get("/api/v1/reglages/ACME-R1/wazuh").json()["disponible"]
    f = a.get("/api/v1/fichier-regles/ACME").json()
    assert f["inclus"] == [] and f["exclus"] == []


def test_fin_prolongation_et_retrait(app, db, world, alert):
    _tickets(app, world, alert, n=1)
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    _keryx(a, m, jours=1)
    db.rollback()
    r = db.scalars(select(Reglage)).one()
    r.fin_at = utcnow() - timedelta(minutes=1)                               # expirée
    db.commit()
    assert _envoi(app, world, alert, 20).status_code == 201                  # plus appliquée
    assert not a.get("/api/v1/reglages/ACME-R1").json()["actif_keryx"]
    assert a.post("/api/v1/reglages/ACME-R1/prolonger", json={"jours": 10, "motif": "Toujours du bruit."}).status_code == 403
    assert m.post("/api/v1/reglages/ACME-R1/prolonger", json={"jours": 91, "motif": "Toujours du bruit."}).status_code == 422
    p = m.post("/api/v1/reglages/ACME-R1/prolonger", json={"jours": 10, "motif": "Réglage Wazuh en attente du client."})
    assert p.status_code == 200 and p.json()["actif_keryx"]
    assert p.json()["historique"][-1]["action"] == "prolongation"
    assert _envoi(app, world, alert, 21).json()["status"] == "ecartee"
    # Retrait : l'exception cesse aussitôt.
    ret = _statut(m, "ACME-R1", "valide", motif="Réglé dans Wazuh, pansement retiré.")
    assert ret.status_code == 200, ret.text
    assert ret.json()["fin_at"] is None and not ret.json()["actif_keryx"], ret.json()
    assert _envoi(app, world, alert, 22).status_code in (200, 201)
    assert m.post("/api/v1/reglages/ACME-R1/prolonger", json={"jours": 10, "motif": "Toujours du bruit."}).status_code == 409


def test_exceptions_seulement_et_cloisonnement(app, db, world, alert):
    _tickets(app, world, alert, n=1)
    _tickets(app, world, alert, client="DELTA", n=1)
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    assert _creer(a, application="keryx", type="niveau", definition={"niveau_cible": "low"}).status_code == 422
    assert _creer(a, type="niveau", definition={"niveau_cible": "low"}).status_code == 201
    assert a.patch("/api/v1/reglages/ACME-R1", json={"application": "keryx"}).status_code == 422
    _keryx(a, m)                                                              # ACME-R2
    # Une alerte de DELTA sur la même règle et le même nom d'agent n'est pas touchée.
    assert _envoi(app, world, alert, 30, client="DELTA").status_code == 201
    assert _envoi(app, world, alert, 31).json()["status"] == "ecartee"
    db.rollback()
    ident = db.scalars(select(AlerteEcartee.id)).one()
    d = login(app, db, "analyst_delta")
    assert d.get("/api/v1/reglages/ACME-R2/ecartees").status_code == 404
    assert d.get(f"/api/v1/alertes-ecartees/{ident}").status_code == 404
    assert d.post(f"/api/v1/alertes-ecartees/{ident}/ticket").status_code == 404
    for u in ("admin", "client_acme"):
        c = login(app, db, u)
        assert c.get(f"/api/v1/alertes-ecartees/{ident}").status_code == 403
        assert c.get("/api/v1/reglages/ACME-R2/ecartees").status_code == 403


def test_retention_et_destruction(app, db, world, alert, settings, tmp_path):
    _tickets(app, world, alert, n=1)
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    _keryx(a, m)
    _envoi(app, world, alert, 40)
    _envoi(app, world, alert, 41)
    db.rollback()
    vieille = db.scalars(select(AlerteEcartee).order_by(AlerteEcartee.wazuh_id)).first()
    vieille.received_at = utcnow() - timedelta(days=800)
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    t.conserver_contexte = False
    db.commit()
    rapport = retention.run(db, settings, utcnow(), "admin", dry_run=False)
    db.commit()
    assert next(x for x in rapport if x["client"] == "ACME")["ecartees"] == 1
    assert db.scalar(select(func.count()).select_from(AlerteEcartee)) == 1
    # Restitution : les alertes écartées viennent du système du client ; destruction : comptées et détruites.
    contenu, _ = restitution.export_bytes(db, settings, t, "manager")
    import io
    import json
    import zipfile
    z = zipfile.ZipFile(io.BytesIO(contenu))
    ec = json.loads(z.read("alertes-ecartees.json"))
    assert len(ec) == 1 and set(ec[0]) == {"id", "wazuh_id", "sha256", "received_at", "payload"}
