"""Catalogue des règles de détection par client et indicateurs par règle (ADR-0040 ; PDIS IV.2.1.i, IV.5.1.e,
IV.3.8.g) : tenue par l'ingestion, taux de faux positifs calculé sur les verdicts, fenêtre, cloisonnement par client."""
from datetime import timedelta

from sqlalchemy import select

from keryx import restitution
from keryx.ids import utcnow
from keryx.models import RegleClient, Tenant, Ticket

from .conftest import ALERT_LOW, ALERT_SSH_BRUTEFORCE, ingest, login

REGLE = ALERT_SSH_BRUTEFORCE["rule"]["id"]


def _alerte(alert, n: int, agent: str = "003"):
    a = alert(ALERT_SSH_BRUTEFORCE)
    a["id"] = f"1732113662.{n}"
    a["agent"]["id"], a["agent"]["name"] = agent, f"srv-{agent}"
    return a


def _verdicts(db, refs_verdicts: dict, **champs):
    db.rollback()
    db.expire_all()
    for ref, verdict in refs_verdicts.items():
        t = db.scalars(select(Ticket).where(Ticket.ref == ref)).one()
        t.verdict = verdict
        t.qualified_at = (t.created_at + timedelta(hours=2)) if verdict else None
        for k, v in champs.items():
            setattr(t, k, v)
    db.commit()


def _regle(c, client="ACME", **params):
    items = c.get("/api/v1/regles", params={"client": client, **params}).json()["items"]
    return next((x for x in items if x["rule_id"] == REGLE), None)


def test_catalogue_tenu_par_l_ingestion(app, db, world, alert):
    key = world["keys"]["ACME"]
    assert ingest(app, key, _alerte(alert, 1)).json()["status"] == "created"
    assert ingest(app, key, _alerte(alert, 2)).json()["status"] == "merged"          # même agent : ticket complété
    assert ingest(app, key, _alerte(alert, 2)).json()["status"] == "duplicate"       # renvoi de Wazuh : pas compté
    assert ingest(app, key, _alerte(alert, 3, agent="004")).json()["status"] == "created"
    ingest(app, key, alert(ALERT_LOW))                                               # sous le seuil : ignorée
    db.rollback()
    lignes = db.scalars(select(RegleClient)).all()
    assert [(r.rule_id, r.alertes_total) for r in lignes] == [(REGLE, 3)]
    r = lignes[0]
    assert r.tenant_id == world["tenants"]["ACME"].id and r.niveau == 10 and "sshd" in r.groupes
    assert r.premiere_vue_at <= r.derniere_vue_at
    # Une alerte de la même règle chez un autre client fait une ligne à part.
    ingest(app, world["keys"]["DELTA"], _alerte(alert, 4))
    db.rollback()
    assert sorted(db.scalars(select(RegleClient.alertes_total)).all()) == [1, 3]


def test_taux_de_faux_positifs_et_indicateurs(app, db, world, alert):
    key = world["keys"]["ACME"]
    refs = [ingest(app, key, _alerte(alert, i, agent=f"0{i:02d}")).json()["ticket"] for i in range(1, 6)]
    _verdicts(db, {refs[0]: "faux_positif", refs[1]: "faux_positif", refs[2]: "faux_positif",
                   refs[3]: "vrai_positif_avere"})
    m = login(app, db, "manager")
    m.put("/api/v1/politique/ACME", json={"criticite_regles": {REGLE: "Faible"}})
    x = _regle(m)
    assert (x["tickets"], x["qualifies"], x["faux_positifs"], x["vrais_positifs"], x["non_qualifies"]) == (5, 4, 3, 1, 1)
    assert x["taux_fp"] == 75.0 and x["taux_fp_pondere"] == 75.0
    assert x["averes_180j"] == 1 and x["alertes_fenetre"] == 5 and x["alertes_total"] == 5
    assert x["qualification_moyenne_h"] == 2.0 and x["criticite_imposee"] == "Faible"
    # Pondéré par les alertes : un faux positif qui a regroupé 7 alertes pèse plus lourd.
    _verdicts(db, {refs[0]: "faux_positif"}, occurrences=7)
    assert _regle(m)["taux_fp_pondere"] == 90.0          # 9 alertes FP sur 10 alertes qualifiées
    # Un ticket rouvert perd son verdict : il sort des tickets qualifiés.
    _verdicts(db, {refs[1]: None})
    x = _regle(m)
    assert (x["qualifies"], x["faux_positifs"], x["taux_fp"]) == (3, 2, 66.7)


def test_fenetre_et_tri(app, db, world, alert):
    key = world["keys"]["ACME"]
    ancien = ingest(app, key, _alerte(alert, 1)).json()["ticket"]
    _verdicts(db, {ancien: "faux_positif"}, created_at=utcnow() - timedelta(days=40))
    m = login(app, db, "manager")
    assert _regle(m)["tickets"] == 0 and _regle(m)["taux_fp"] is None              # hors des 30 jours par défaut
    assert _regle(m, fenetre=60)["taux_fp"] == 100.0
    a = alert(ALERT_SSH_BRUTEFORCE)
    a["id"], a["rule"]["id"], a["rule"]["description"] = "1732113662.77", "100200", "Custom: repeated failures"
    a["rule"]["groups"] = ["custom"]
    ingest(app, key, a)
    items = m.get("/api/v1/regles", params={"fenetre": 60}).json()["items"]
    assert [x["rule_id"] for x in items] == [REGLE, "100200"]                       # taux connu d'abord
    assert [x["rule_id"] for x in m.get("/api/v1/regles", params={"q": "custom"}).json()["items"]] == ["100200"]
    assert m.get("/api/v1/regles", params={"q": "sshd"}).json()["total"] == 1       # groupe exact
    assert m.get("/api/v1/regles", params={"tri": "nimporte"}).status_code == 422
    assert m.get("/api/v1/regles", params={"fenetre": 0}).status_code == 422
    assert m.get("/api/v1/regles", params={"fenetre": 367}).status_code == 422


def test_cloisonnement_par_client(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], _alerte(alert, 1))
    d = alert(ALERT_SSH_BRUTEFORCE)
    d["id"], d["rule"]["id"] = "1732113662.88", "100900"
    ingest(app, world["keys"]["DELTA"], d)
    m = login(app, db, "manager")
    assert {(x["client"], x["rule_id"]) for x in m.get("/api/v1/regles").json()["items"]} == {("ACME", REGLE), ("DELTA", "100900")}
    a = login(app, db, "analyst_acme")
    assert {(x["client"], x["rule_id"]) for x in a.get("/api/v1/regles").json()["items"]} == {("ACME", REGLE)}
    # Client d'une autre équipe : même réponse qu'un client inexistant.
    assert a.get("/api/v1/regles", params={"client": "DELTA"}).status_code == 404
    assert a.get("/api/v1/regles", params={"client": "ZZZ"}).status_code == 404
    assert a.get("/api/v1/regles/DELTA/100900").status_code == 404
    assert a.get(f"/api/v1/regles/ACME/{REGLE}").status_code == 200
    assert a.get("/api/v1/regles/ACME/100900").status_code == 404                  # règle d'un autre client
    for u in ("admin", "client_acme"):
        c = login(app, db, u)
        assert c.get("/api/v1/regles").status_code == 403
        assert c.get(f"/api/v1/regles/ACME/{REGLE}").status_code == 403


def test_detail_d_une_regle(app, db, world, alert):
    key = world["keys"]["ACME"]
    r1 = ingest(app, key, _alerte(alert, 1, agent="010")).json()["ticket"]
    r2 = ingest(app, key, _alerte(alert, 2, agent="011")).json()["ticket"]
    ingest(app, key, _alerte(alert, 3, agent="011"))
    _verdicts(db, {r1: "faux_positif", r2: "vrai_positif_non_avere"})
    d = login(app, db, "analyst_acme").get(f"/api/v1/regles/ACME/{REGLE}").json()
    assert d["client"] == "ACME" and d["taux_fp"] == 50.0 and d["fenetre_jours"] == 30
    assert d["agents"] == [{"agent": "srv-010", "tickets": 1, "faux_positifs": 1, "vrais_positifs": 0},
                           {"agent": "srv-011", "tickets": 1, "faux_positifs": 0, "vrais_positifs": 1}]
    assert [t["ref"] for t in d["tickets_recents"]] == [r2, r1]
    m = login(app, db, "manager")
    assert m.get("/api/v1/regles/ACME/r%C3%A8gle").status_code == 422             # identifiant mal formé
    assert m.get("/api/v1/regles/ACME/424242").status_code == 404


def test_destruction_du_client_efface_son_catalogue(app, db, world, alert, settings):
    ingest(app, world["keys"]["ACME"], _alerte(alert, 1))
    ingest(app, world["keys"]["DELTA"], _alerte(alert, 2))
    db.rollback()
    acme = db.get(Tenant, world["tenants"]["ACME"].id)
    simu = restitution.destroy_client(db, settings, acme, "admin", dry_run=True, sans_export=True)
    assert simu["regles"] == 1
    restitution.destroy_client(db, settings, acme, "admin", dry_run=False, sans_export=True)
    db.commit()
    assert [r.tenant_id for r in db.scalars(select(RegleClient))] == [world["tenants"]["DELTA"].id]
