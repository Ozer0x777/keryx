"""Réglage des règles de détection (ADR-0040, lot 3 ; PDIS IV.2.1.i, j, n, IV.5.1.e, f, IV.3.8.g) : circuit à six
états, validation par un autre que l'auteur, preuves du même client et de la même règle, audit, cloisonnement."""
from sqlalchemy import select

from keryx import restitution
from keryx.models import AuditEntry, Tenant, Ticket

from .conftest import ALERT_SSH_BRUTEFORCE, ingest, login

REGLE = ALERT_SSH_BRUTEFORCE["rule"]["id"]
MOTIF = "Tâche de supervision interne qui échoue chaque nuit sur srv-003 : bruit connu."


def _alerte(alert, n: int, agent: str = "003", regle: str = REGLE):
    a = alert(ALERT_SSH_BRUTEFORCE)
    a["id"] = f"1732113662.{n}"
    a["agent"]["id"], a["agent"]["name"] = agent, f"srv-{agent}"
    a["rule"]["id"] = regle
    return a


def _tickets(app, world, alert, client="ACME", n=2, regle=REGLE):
    return [ingest(app, world["keys"][client], _alerte(alert, i + (100 if client == "DELTA" else 0), agent=f"0{i:02d}", regle=regle)).json()["ticket"]
            for i in range(1, n + 1)]


def _creer(c, **champs):
    body = {"client": "ACME", "rule_id": REGLE, "type": "exception", "origine": "faux_positifs", "motif": MOTIF,
            "definition": {"agents": ["srv-003"]}, **champs}
    return c.post("/api/v1/reglages", json=body)


def _statut(c, ref, statut, **champs):
    return c.post(f"/api/v1/reglages/{ref}/statut", json={"statut": statut, **champs})


def test_cycle_complet_et_quatre_yeux(app, db, world, alert):
    refs = _tickets(app, world, alert)
    a = login(app, db, "analyst_acme")
    r = _creer(a, tickets=refs, motif="trop court")
    assert r.status_code == 201, r.text
    g = r.json()
    assert g["ref"] == "ACME-R1" and g["statut"] == "a_examiner" and g["preuves"] == 2
    assert g["regle_description"].startswith("sshd") and g["cree_par"] == "analyst_acme"
    assert _statut(a, "ACME-R1", "propose").status_code == 409                   # motif trop court
    assert a.patch("/api/v1/reglages/ACME-R1", json={"motif": MOTIF}).status_code == 200
    assert _statut(a, "ACME-R1", "propose").json()["statut"] == "propose"
    assert a.patch("/api/v1/reglages/ACME-R1", json={"motif": MOTIF + " !"}).status_code == 409   # proposé : figé
    assert _statut(a, "ACME-R1", "valide").status_code == 409                    # un analyste ne valide pas
    m = login(app, db, "manager")
    assert _statut(m, "ACME-R1", "valide").json()["valide_par"] == "manager"
    assert _statut(a, "ACME-R1", "deploye").status_code == 409                   # version du jeu de règles manquante
    d = _statut(a, "ACME-R1", "deploye", version_regles="regles-2026.12.21")
    assert d.status_code == 200 and d.json()["statut"] == "deploye"
    db.rollback()
    assert db.get(Tenant, world["tenants"]["ACME"].id).version_regles == "regles-2026.12.21"
    # Les nouveaux tickets du client portent la version déployée (PDIS IV.2.1.w).
    nouveau = ingest(app, world["keys"]["ACME"], _alerte(alert, 50, agent="050")).json()["ticket"]
    db.rollback()
    assert db.scalars(select(Ticket).where(Ticket.ref == nouveau)).one().rule_version == "regles-2026.12.21"
    assert _statut(a, "ACME-R1", "verifie").status_code == 409                   # un manager déclare vérifié
    v = _statut(m, "ACME-R1", "verifie").json()
    assert v["statut"] == "verifie" and v["transitions"] == []
    assert [(h["action"], h["details"].get("vers")) for h in v["historique"]] == [
        ("create", None), ("update", None), ("statut", "propose"), ("statut", "valide"), ("statut", "deploye"),
        ("statut", "verifie")]
    db.rollback()
    actions = db.scalars(select(AuditEntry.action).where(AuditEntry.object_id == "ACME-R1")).all()
    assert actions.count("reglage.statut") == 4 and "reglage.create" in actions


def test_un_manager_ne_valide_pas_sa_propre_proposition(app, db, world, alert):
    _tickets(app, world, alert, n=1)
    m = login(app, db, "manager")
    assert _creer(m).status_code == 201
    assert _statut(m, "ACME-R1", "propose").status_code == 200
    r = _statut(m, "ACME-R1", "valide")
    assert r.status_code == 409 and "autre manager" in r.json()["detail"]


def test_renvoi_retrait_et_abandon(app, db, world, alert):
    _tickets(app, world, alert, n=1)
    a = login(app, db, "analyst_acme")
    m = login(app, db, "manager")
    _creer(a)
    _statut(a, "ACME-R1", "propose")
    assert _statut(m, "ACME-R1", "a_examiner").status_code == 409                # motif du renvoi exigé
    r = _statut(m, "ACME-R1", "a_examiner", motif="Préciser l'agent visé.").json()
    assert r["statut"] == "a_examiner" and r["propose_par"] is None
    _statut(a, "ACME-R1", "propose")
    _statut(m, "ACME-R1", "valide")
    _statut(a, "ACME-R1", "deploye", version_regles="v2")
    assert _statut(a, "ACME-R1", "valide", motif="Retiré de Wazuh.").status_code == 409   # retrait : manager
    r = _statut(m, "ACME-R1", "valide", motif="Retiré de Wazuh après une régression.").json()
    assert r["statut"] == "valide" and r["dates"]["deploye"] is None
    # Abandon : l'analyste seulement pour son réglage encore à examiner.
    _creer(a)
    _statut(a, "ACME-R2", "propose")
    assert _statut(a, "ACME-R2", "abandonne", motif="Finalement inutile.").status_code == 409
    assert _statut(m, "ACME-R2", "abandonne", motif="Finalement inutile.").json()["statut"] == "abandonne"
    _creer(a)
    assert _statut(a, "ACME-R3", "abandonne", motif="Doublon de ACME-R1.").json()["statut"] == "abandonne"
    assert _statut(m, "ACME-R3", "a_examiner", motif="Rouvrir le réglage.").status_code == 409     # état final
    assert a.post("/api/v1/reglages/ACME-R3/preuves", json={"tickets": ["ACME-1"]}).status_code == 409


def test_controles_de_saisie(app, db, world, alert):
    refs = _tickets(app, world, alert, n=1)
    a = login(app, db, "analyst_acme")
    assert _creer(a, rule_id="424242").status_code == 422                       # règle jamais vue chez ce client
    assert _creer(a, definition={"ips": ["10.0.0.300"]}).status_code == 422
    assert _creer(a, definition={"agents": ["srv web"]}).status_code == 422
    assert _creer(a, definition={"champs": [{"nom": "data.srcuser", "valeur": "a\nb"}]}).status_code == 422
    assert _creer(a, definition={"inconnu": 1}).status_code == 422
    assert _creer(a, tickets=["ACME-999"]).status_code == 422
    assert _creer(a, type="desactivation", definition={}).status_code == 201     # rien à viser
    r = _creer(a, definition={"ips": ["10.0.0.5", "10.0.0.0/24"]}).json()
    assert r["definition"]["ips"] == ["10.0.0.0/24", "10.0.0.5/32"]
    assert _creer(a, definition={}).status_code == 201
    v = _statut(a, "ACME-R3", "propose")
    assert v.status_code == 409 and "au moins un agent" in v.json()["detail"]
    assert _creer(a, type="niveau", definition={"niveau_cible": "low"}).status_code == 201
    assert _creer(a, type="niveau", definition={"niveau_cible": "faible"}).status_code == 422
    n = _creer(a, type="nouvelle_regle", rule_id=None, origine="veille", definition={"description": "Exécution de certutil -urlcache"})
    assert n.status_code == 201 and n.json()["rule_id"] is None
    d = _creer(a, origine="demande_client").json()
    assert d["demande_client_at"] is not None                                   # IV.5.1.f : date de la demande
    # Preuve d'une autre règle : refusée.
    x = alert(ALERT_SSH_BRUTEFORCE)
    x["id"], x["rule"]["id"], x["agent"]["id"] = "1732113662.71", "100200", "071"
    autre = ingest(app, world["keys"]["ACME"], x).json()["ticket"]
    assert _creer(a, tickets=[refs[0], autre]).status_code == 422


def test_cloisonnement_par_client(app, db, world, alert):
    _tickets(app, world, alert, n=1)
    delta = _tickets(app, world, alert, client="DELTA", n=1)
    a = login(app, db, "analyst_acme")
    assert _creer(a).json()["ref"] == "ACME-R1"
    assert _creer(a, tickets=delta).status_code == 422                          # ticket d'un autre client
    assert _creer(a, client="DELTA").status_code == 404
    d = login(app, db, "analyst_delta")
    assert _creer(d, client="DELTA").json()["ref"] == "DELTA-R1"               # numérotation par client
    for c, autre in ((d, "ACME-R1"), (a, "DELTA-R1")):
        assert c.get(f"/api/v1/reglages/{autre}").status_code == 404
        assert c.patch(f"/api/v1/reglages/{autre}", json={"motif": MOTIF}).status_code == 404
        assert _statut(c, autre, "propose").status_code == 404
    assert [x["ref"] for x in a.get("/api/v1/reglages").json()["items"]] == ["ACME-R1"]
    assert a.get("/api/v1/reglages", params={"client": "DELTA"}).status_code == 404
    m = login(app, db, "manager")
    assert {x["ref"] for x in m.get("/api/v1/reglages").json()["items"]} == {"ACME-R1", "DELTA-R1"}
    assert m.get("/api/v1/reglages", params={"statut": "a_examiner,propose"}).json()["total"] == 2
    assert m.get("/api/v1/reglages", params={"statut": "nimporte"}).status_code == 422
    for u in ("admin", "client_acme"):
        c = login(app, db, u)
        assert c.get("/api/v1/reglages").status_code == 403
        assert c.get("/api/v1/reglages/ACME-R1").status_code == 403
        assert _creer(c).status_code == 403


def test_preuves_et_destruction(app, db, world, alert, settings):
    refs = _tickets(app, world, alert, n=3)
    a = login(app, db, "analyst_acme")
    _creer(a, tickets=refs[:1])
    r = a.post("/api/v1/reglages/ACME-R1/preuves", json={"tickets": refs}).json()
    assert r["preuves"] == 3 and {p["ref"] for p in r["liste_preuves"]} == set(refs)
    assert a.delete(f"/api/v1/reglages/ACME-R1/preuves/{refs[0]}").json()["preuves"] == 2
    assert a.delete(f"/api/v1/reglages/ACME-R1/preuves/{refs[0]}").status_code == 404
    db.rollback()
    acme = db.get(Tenant, world["tenants"]["ACME"].id)
    simu = restitution.destroy_client(db, settings, acme, "admin", dry_run=True, sans_export=True)
    assert (simu["reglages"], simu["reglages_preuves"]) == (1, 2) and simu["reglages_historique"] >= 3
    restitution.destroy_client(db, settings, acme, "admin", dry_run=False, sans_export=True)
    db.commit()
