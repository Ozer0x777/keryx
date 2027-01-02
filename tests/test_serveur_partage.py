"""Serveur Wazuh partagé : le client d'une alerte se déduit du groupe de l'agent, et n'est jamais deviné.
[ADR-0056 ; PDIS IV.3.8.g ; PRIS IV.3.d]"""
import copy
import os
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, text
from sqlalchemy.exc import OperationalError

from keryx import audit, portee, retention, restitution, serveurs
from keryx.ids import utcnow
from keryx.models import AlerteAAttribuer, AuditEntry, Notification, RawAlert, ServeurPartage, Tenant, Ticket, WazuhAgent, WazuhAgentEvent

from .conftest import ALERT_CRITICAL, ALERT_SSH_BRUTEFORCE, ingest, login
from .test_cloisonnement_matrice import creer_compte
from .test_rafales import _astreinte

PG = bool(os.environ.get("KERYX_TEST_PG_URL"))
API = "https://wazuh.exemple.test:55000"
MOTIF = "Alerte du serveur, sans suite."


def _tenant(db, cle):
    db.rollback()
    return db.scalars(select(Tenant).where(Tenant.key == cle)).one()


def _agent(db, cle, numero, nom, groupes=None, **kw):
    t = _tenant(db, cle)
    db.add(WazuhAgent(tenant_id=t.id, agent_id=numero, name=nom, status="active",
                      groups=groupes or ["default", t.wazuh_api_group], **kw))
    db.add(WazuhAgentEvent(tenant_id=t.id, agent_id=numero, status="active", source=API))      # comme le fait un relevé
    db.commit()


@pytest.fixture
def partage(app, db, world):
    """ACME et DELTA sur le même manager, chacun son groupe ; une clé partagée ; un agent chacun."""
    for cle in ("ACME", "DELTA"):
        t = _tenant(db, cle)
        t.wazuh_api_url, t.wazuh_api_group, t.wazuh_agents_polled_at = API, cle.lower(), utcnow()
        db.commit()
    _agent(db, "ACME", "003", "srv-web-01")
    _agent(db, "DELTA", "007", "srv-delta-01")
    r = login(app, db, "admin").post("/api/v1/admin/api-keys", json={"serveur": API, "name": "wazuh-commun"})
    assert r.status_code == 201, r.text
    return r.json()["key"]


def _alerte(numero="003", nom="srv-web-01", ident="p1", base=ALERT_SSH_BRUTEFORCE):
    a = copy.deepcopy(base)
    a["id"], a["agent"] = ident, {"id": numero, "name": nom, "ip": "10.0.0.3"}
    return a


def _finding(groupes, ident="f1"):
    return {"_id": ident, "_index": "wazuh-findings-v5-x", "_source": {
        "@timestamp": "2026-12-31T10:00:00Z", "wazuh": {
            "rule": {"id": "11111111-1111-4111-8111-111111111111", "level": "high", "title": "essai", "tags": []},
            "agent": {"id": "042", "name": "poste-42", "groups": groupes}}}}


def _attente(db):
    db.rollback()
    return db.scalars(select(AlerteAAttribuer).order_by(AlerteAAttribuer.received_at)).all()


def _refs(db):
    db.rollback()
    return sorted(db.scalars(select(Ticket.ref)))


# ---------------------------------------------------------------- reconnaissance
def test_chaque_alerte_va_au_client_de_son_agent(app, db, world, partage):
    assert ingest(app, partage, _alerte()).json()["ticket"] == "ACME-1"
    assert ingest(app, partage, _alerte("007", "srv-delta-01", "p2")).json()["ticket"] == "DELTA-1"
    assert ingest(app, partage, _alerte()).json()["status"] == "duplicate"
    assert _attente(db) == []
    a, d = login(app, db, "analyst_acme"), login(app, db, "analyst_delta")
    assert [x["ref"] for x in a.get("/api/v1/tickets").json()["items"]] == ["ACME-1"]
    assert [x["ref"] for x in d.get("/api/v1/tickets").json()["items"]] == ["DELTA-1"]
    assert audit.verify_chain(db) == (True, None)


@pytest.mark.parametrize("numero,nom,raison", [
    ("000", "wazuh-manager-01", "serveur"), ("", "", "serveur"), ("099", "inconnue", "agent_inconnu"),
    ("003", "autre-machine", "nom_different"), ("007", "srv-web-01", "nom_different")])
def test_dans_le_doute_aucun_client(app, db, world, partage, numero, nom, raison):
    r = ingest(app, partage, _alerte(numero, nom))
    assert (r.status_code, r.json()) == (202, {"status": "a_attribuer"})
    assert [y.raison for y in _attente(db)] == [raison] and _refs(db) == [] and db.scalars(select(RawAlert)).all() == []
    assert ingest(app, partage, _alerte(numero, nom)).json()["status"] == "duplicate" and len(_attente(db)) == 1


def test_agent_de_deux_clients_absent_du_releve_ou_releve_ancien(app, db, world, partage):
    _agent(db, "DELTA", "003", "srv-web-01")                                         # même agent des deux côtés
    ingest(app, partage, _alerte(ident="a"))
    t = _tenant(db, "DELTA")
    double = db.scalars(select(WazuhAgent).where(WazuhAgent.tenant_id == t.id, WazuhAgent.agent_id == "003")).one()
    double.missed = 1                                                                # DELTA vient de le perdre
    db.commit()
    ingest(app, partage, _alerte(ident="b"))
    db.rollback()
    db.delete(db.get(WazuhAgent, double.id))
    db.execute(delete(WazuhAgentEvent).where(WazuhAgentEvent.tenant_id == t.id, WazuhAgentEvent.agent_id == "003"))
    db.commit()
    acme = _tenant(db, "ACME")
    ligne = db.scalars(select(WazuhAgent).where(WazuhAgent.tenant_id == acme.id)).one()
    ligne.missed = 1
    db.commit()
    ingest(app, partage, _alerte(ident="c"))
    ligne = db.get(WazuhAgent, ligne.id)
    ligne.missed = 0
    _t = db.get(Tenant, acme.id)
    _t.wazuh_agents_polled_at = utcnow() - timedelta(hours=25)
    db.commit()
    ingest(app, partage, _alerte(ident="d"))
    assert [x.raison for x in _attente(db)] == ["plusieurs_clients", "agent_deplace", "agent_inconnu", "releve_ancien"]


def test_wazuh_5_groupe_porte_par_l_alerte(app, db, world, partage):
    assert ingest(app, partage, _finding(["default", "delta"])).json()["ticket"] == "DELTA-1"
    ingest(app, partage, _finding(["acme", "delta"], "f2"))
    ingest(app, partage, _finding(["default"], "f3"))
    ingest(app, partage, _finding({"acme": 1}, "f4"))
    assert ingest(app, partage, _finding(["acme", *(f"g{i}" for i in range(60)), "delta"], "f5")).json()["status"] == "a_attribuer"
    assert [x.raison for x in _attente(db)] == ["plusieurs_clients", "sans_groupe", "sans_groupe", "plusieurs_clients"]


def test_deux_clients_au_meme_groupe_ou_sans_groupe_ne_recoivent_rien(app, db, world, partage):
    t = _tenant(db, "DELTA")
    t.wazuh_api_group = "acme"
    db.commit()
    assert ingest(app, partage, _alerte()).json()["status"] == "a_attribuer"
    t = _tenant(db, "DELTA")
    t.wazuh_api_group = None
    db.commit()
    assert ingest(app, partage, _finding(["autre"])).json()["status"] == "a_attribuer"
    # DELTA, sans groupe, reste un client possible : l'alerte n'est montrée qu'à qui voit aussi DELTA.
    creer_compte(app, db, "manager_acme", "manager", [_tenant(db, "ACME")])
    assert login(app, db, "manager_acme").get("/api/v1/a-attribuer").json()["total"] == 0


def test_sous_le_seuil_battement_et_serveur_sans_client(app, db, world, partage):
    bas = _alerte("000", "wazuh-manager-01")
    bas["rule"]["level"] = 3
    assert ingest(app, partage, bas).json()["status"] == "ignored" and _attente(db) == []
    battement = {**bas, "id": "b", "rule": {"id": "100999", "level": 3, "description": "b", "groups": ["keryx_battement"]}}
    assert ingest(app, partage, battement).json() == {"status": "battement"}
    assert _tenant(db, "ACME").battement_at and _tenant(db, "DELTA").battement_at
    for cle in ("ACME", "DELTA"):
        t = _tenant(db, cle)
        t.wazuh_api_url = "https://ailleurs.exemple.test:55000"
        db.commit()
    r = ingest(app, partage, _alerte(ident="z"))
    assert r.status_code == 503 and r.headers["Retry-After"] == "300"                # gardée par le manager


@pytest.fixture
def etroit(settings):
    """Avant la construction de l'application : les limites sont lues à ce moment."""
    settings.ingest_client_limit, settings.ingest_reserve = 2, 1


def test_lot_et_debit(etroit, app, db, world, partage):
    crit = _alerte("099", "x", "c", ALERT_CRITICAL)
    lot = [_alerte(ident="l1"), _alerte("007", "srv-delta-01", "l2"), *(_alerte("099", "x", f"u{i}") for i in range(3)), crit,
           _alerte(ident="l3")]
    r = TestClient(app).post("/api/v1/ingest/wazuh/lot", json={"alertes": lot}, headers={"Authorization": f"Bearer {partage}"})
    # Les alertes sans client comptent dans le débit du serveur ; une alerte grave garde la part réservée ; les clients
    # reconnus gardent chacun le leur.
    assert [x["code"] for x in r.json()["resultats"]] == [201, 201, 202, 202, 429, 202, 200]
    assert _tenant(db, "ACME").limitation_at is None


# ---------------------------------------------------------------- reprise après un relevé
def test_agent_reconnu_apres_le_releve(app, db, world, settings, partage):
    ingest(app, partage, _alerte("044", "nouveau", "n1"))
    ingest(app, partage, _alerte("044", "nouveau", "n2"))
    ingest(app, partage, _alerte("000", "wazuh-manager-01", "n3"))
    assert serveurs.reprendre(app.state.SessionLocal, settings) == 0
    _agent(db, "DELTA", "044", "nouveau")
    assert serveurs.reprendre(app.state.SessionLocal, settings) == 2
    assert _refs(db) == ["DELTA-1"] and [x.agent_id for x in _attente(db)] == ["000"]
    t = db.scalars(select(Ticket)).one()
    assert t.occurrences == 2 and t.agent_name == "nouveau"
    e = db.scalars(select(AuditEntry).where(AuditEntry.action == "alerte.attribuee")).all()
    assert len(e) == 2 and {x.tenant_id for x in e} == {_tenant(db, "DELTA").id} and e[0].details["ticket"] == "DELTA-1"
    assert ingest(app, partage, _alerte("044", "nouveau", "n1")).json()["status"] == "duplicate"


def test_releve_manque_l_alerte_rejoint_son_client_au_suivant(app, db, world, settings, partage):
    a = db.scalars(select(WazuhAgent).where(WazuhAgent.agent_id == "003")).one()
    a.missed = 1
    db.commit()
    assert ingest(app, partage, _alerte()).json()["status"] == "a_attribuer"
    a = db.get(WazuhAgent, a.id)
    a.missed = 0
    db.commit()
    assert serveurs.reprendre(app.state.SessionLocal, settings) == 1 and _refs(db) == ["ACME-1"]


def test_alertes_sous_le_seuil_ne_bloquent_pas_la_reprise(app, db, world, settings, partage, monkeypatch):
    monkeypatch.setattr(serveurs, "REPRISE_MAX", 2)
    for i in range(3):
        ingest(app, partage, _alerte("044", "bavard", f"b{i}"))
    ingest(app, partage, _alerte("045", "grave", "g", ALERT_CRITICAL))
    settings.min_rule_level = 13
    _agent(db, "DELTA", "044", "bavard")
    _agent(db, "DELTA", "045", "grave")
    for _ in range(3):
        serveurs.reprendre(app.state.SessionLocal, settings)
    assert _refs(db) == ["DELTA-1"] and [x.raison for x in _attente(db)] == ["sous_threshold"] * 3


def _deplacer(db):
    """L'agent 003 passe d'ACME à DELTA, relevés faits des deux côtés."""
    db.rollback()
    db.delete(db.scalars(select(WazuhAgent).where(WazuhAgent.agent_id == "003")).one())
    db.commit()
    _agent(db, "DELTA", "003", "srv-web-01")


def test_renvoi_apres_un_changement_de_groupe(app, db, world, partage):
    ingest(app, partage, _alerte())
    _deplacer(db)
    assert ingest(app, partage, _alerte()).json() == {"status": "duplicate"}         # ni seconde copie, ni référence rendue
    assert _attente(db) == [] and _refs(db) == ["ACME-1"]


def test_alerte_d_avant_le_changement_de_groupe_jamais_donnee_au_nouveau_client(app, db, world, settings, partage):
    t = _tenant(db, "ACME")
    t.wazuh_agents_polled_at = utcnow() - timedelta(hours=25)
    db.commit()
    assert ingest(app, partage, _alerte(ident="attente")).json()["status"] == "a_attribuer"
    _deplacer(db)
    assert ingest(app, partage, _alerte(ident="file")).json()["status"] == "a_attribuer"      # restée dans la file du manager
    assert serveurs.reprendre(app.state.SessionLocal, settings) == 0
    assert _refs(db) == [] and [x.raison for x in _attente(db)] == ["agent_deplace", "agent_deplace"]
    recente = {**_alerte(ident="apres"), "timestamp": (utcnow() + timedelta(seconds=5)).isoformat()}
    assert ingest(app, partage, recente).json()["ticket"] == "DELTA-1"


# ---------------------------------------------------------------- clients du serveur qui changent
def _patch(app, db, cle, **champs):
    adm = login(app, db, "admin")
    r = adm.patch(f"/api/v1/admin/clients/{cle}", json=champs)
    assert r.status_code == 200, r.text
    return adm


def test_client_retire_du_serveur_toujours_concerne(app, db, world, partage):
    adm = _patch(app, db, "ACME", wazuh_api_url="")
    assert ingest(app, partage, _alerte()).json()["status"] == "a_attribuer"         # ses agents envoient toujours
    assert ingest(app, partage, _finding(["acme"])).json()["status"] == "a_attribuer"
    creer_compte(app, db, "manager_delta", "manager", [_tenant(db, "DELTA")])
    assert login(app, db, "manager_delta").get("/api/v1/a-attribuer").json()["total"] == 0
    m = login(app, db, "manager")
    vu = m.get("/api/v1/a-attribuer").json()["items"]
    assert len(vu) == 2 and [c["key"] for c in vu[0]["clients"]] == ["ACME", "DELTA"]
    r = m.post("/api/v1/a-attribuer/attribuer", json={"ids": [vu[1]["id"]], "client": "ACME"})
    assert r.json()["items"][0]["ticket"] == "ACME-1"
    # La rotation garde la mémoire des clients
    k = next(x for x in adm.get("/api/v1/admin/api-keys").json()["items"] if x.get("serveur"))
    assert adm.post(f"/api/v1/admin/api-keys/{k['id']}/rotate").json()["clients"] == ["ACME", "DELTA"]


def test_client_ajoute_apres_la_reception(app, db, world, partage):
    ident = _un(app, db, partage)
    db.add(Tenant(key="EPSI", name="Epsilon"))
    db.commit()
    _patch(app, db, "EPSI", wazuh_api_url=API, wazuh_api_group="epsi")
    m = login(app, db, "manager")                                                    # ACME et DELTA, pas Epsilon
    assert m.get("/api/v1/a-attribuer").json()["total"] == 0 and m.get("/api/v1/rafales").json()["a_attribuer"]["nombre"] == 0
    assert m.post("/api/v1/a-attribuer/attribuer", json={"ids": [ident], "client": "ACME"}).status_code == 404
    # Agent relevé chez ACME qui porte aussi le groupe d'Epsilon
    a = db.scalars(select(WazuhAgent).where(WazuhAgent.agent_id == "003")).one()
    a.groups = ["acme", "epsi"]
    db.commit()
    assert ingest(app, partage, _alerte()).json()["status"] == "a_attribuer" and _refs(db) == []


def test_un_client_bruyant_ne_ferme_pas_la_cle_aux_autres(etroit, app, db, world, partage):
    codes = [ingest(app, partage, _alerte(ident=f"b{i}")).status_code for i in range(40)]
    assert codes[-1] == 429
    assert ingest(app, partage, _alerte("007", "srv-delta-01", "g", ALERT_CRITICAL)).json()["ticket"] == "DELTA-1"


# ---------------------------------------------------------------- qui voit, qui agit
def _un(app, db, cle, ident="m1", numero="099"):
    ingest(app, cle, _alerte(numero, "machine-secrete", ident))
    return next(x.id for x in _attente(db) if x.wazuh_id == ident)


def test_reserve_au_manager_de_tous_les_clients_du_serveur(app, db, world, partage):
    ident = _un(app, db, partage)
    creer_compte(app, db, "manager_acme", "manager", [_tenant(db, "ACME")])
    m = login(app, db, "manager")
    vu = m.get("/api/v1/a-attribuer").json()
    assert vu["total"] == 1 and vu["items"][0]["agent"]["name"] == "machine-secrete"
    assert [c["key"] for c in vu["items"][0]["clients"]] == ["ACME", "DELTA"]
    assert m.get("/api/v1/rafales").json()["a_attribuer"] == {"nombre": 1, "graves": 0}
    partiel = login(app, db, "manager_acme")
    r = partiel.get("/api/v1/a-attribuer")
    assert r.json()["items"] == [] and r.json()["total"] == 0 and "machine-secrete" not in r.text
    assert partiel.get("/api/v1/rafales").json()["a_attribuer"]["nombre"] == 0
    inconnu = partiel.post("/api/v1/a-attribuer/attribuer", json={"ids": ["x"], "client": "ACME"})
    for corps, url in (({"ids": [ident], "client": "ACME"}, "attribuer"), ({"ids": [ident], "motif": MOTIF}, "ecarter")):
        r = partiel.post(f"/api/v1/a-attribuer/{url}", json=corps)
        assert r.status_code == 404 and r.json()["detail"] == inconnu.json()["detail"]
    for compte in ("analyst_acme", "client_acme", "admin"):
        c = login(app, db, compte)
        assert c.get("/api/v1/a-attribuer").status_code == 403
        assert c.post("/api/v1/a-attribuer/attribuer", json={"ids": [ident], "client": "ACME"}).status_code == 403
        assert c.post("/api/v1/a-attribuer/ecarter", json={"ids": [ident], "motif": MOTIF}).status_code == 403
    assert len(_attente(db)) == 1 and _refs(db) == []


def test_attribuer_et_ecarter(app, db, world, partage):
    a, b, c = (_un(app, db, partage, i) for i in ("m1", "m2", "m3"))
    m = login(app, db, "manager")
    assert m.post("/api/v1/a-attribuer/attribuer", json={"ids": [a], "client": "ZETA"}).status_code == 422
    # Une seule alerte inconnue refuse toute la demande
    assert m.post("/api/v1/a-attribuer/attribuer", json={"ids": [a, "absente"], "client": "DELTA"}).status_code == 404
    assert len(_attente(db)) == 3
    r = m.post("/api/v1/a-attribuer/attribuer", json={"ids": [a, b], "client": "DELTA"}).json()
    assert [x["status"] for x in r["items"]] == ["created", "merged"] and _refs(db) == ["DELTA-1"]
    assert m.post("/api/v1/a-attribuer/ecarter", json={"ids": [c], "motif": "court"}).status_code == 422
    assert m.post("/api/v1/a-attribuer/ecarter", json={"ids": [c], "motif": MOTIF}).json() == {"ecartees": 1}
    assert m.get("/api/v1/a-attribuer").json()["total"] == 0
    e = m.get("/api/v1/a-attribuer", params={"ecartees": True}).json()["items"][0]["ecartee"]
    assert (e["par"], e["motif"]) == ("manager", MOTIF)
    # L'entrée sans client est lisible par tous les managers : ni machine, ni motif
    db.rollback()
    j = db.scalars(select(AuditEntry).where(AuditEntry.action == "alertes.ecartees")).one()
    assert j.tenant_id is None and list(j.details) == ["alertes_sha256"]
    # Une alerte écartée par erreur se rattrape
    assert m.post("/api/v1/a-attribuer/attribuer", json={"ids": [c], "client": "ACME"}).status_code == 200
    assert _refs(db) == ["ACME-1", "DELTA-1"] and _attente(db) == []
    assert audit.verify_chain(db) == (True, None)


def test_client_d_un_autre_serveur_refuse(app, db, world, partage):
    ident = _un(app, db, partage)
    autre = Tenant(key="EPSI", name="Epsilon")
    db.add(autre)
    db.commit()
    creer_compte(app, db, "manager_tous", "manager", db.scalars(select(Tenant)).all())
    r = login(app, db, "manager_tous").post("/api/v1/a-attribuer/attribuer", json={"ids": [ident], "client": "EPSI"})
    assert r.status_code == 422 and "relié" in r.json()["detail"] and _refs(db) == []


def test_alerte_ignoree_par_l_ingestion_reste_dans_la_liste(app, db, world, settings, partage):
    ident = _un(app, db, partage)
    settings.min_rule_level = 13
    r = login(app, db, "manager").post("/api/v1/a-attribuer/attribuer", json={"ids": [ident], "client": "ACME"})
    assert r.json()["items"] == [{"status": "ignored", "ticket": None}] and len(_attente(db)) == 1


def test_l_admin_ne_lit_ni_la_machine_ni_la_regle(app, db, world, partage):
    ident = _un(app, db, partage)
    login(app, db, "manager").post("/api/v1/a-attribuer/attribuer", json={"ids": [ident], "client": "ACME"})
    r = login(app, db, "admin").get("/api/v1/audit/entries")
    assert "alerte.attribuee" in r.text and "machine-secrete" not in r.text


def test_table_fermee_hors_de_la_portee_systeme(app, db, world, partage):
    _un(app, db, partage)
    ids = [t.id for t in db.scalars(select(Tenant))]
    for p in (portee.portee_clients(ids), portee.Portee(portee.ADMIN)):
        with app.state.SessionLocal() as s:
            portee.declarer(s, p)
            with pytest.raises(portee.HorsPortee):
                s.scalars(select(AlerteAAttribuer)).all()
    with app.state.SessionLocal() as s, pytest.raises((portee.HorsPortee, portee.PorteeAbsente)):
        s.scalars(select(AlerteAAttribuer)).all()


@pytest.mark.skipif(not PG, reason="Row-Level Security : PostgreSQL seulement")
def test_rls_ferme_la_table_au_sql_brut(app, db, world, partage):
    _un(app, db, partage)
    ids = [t.id for t in db.scalars(select(Tenant))]
    compte = text("SELECT count(*) FROM alertes_a_attribuer")
    for p, attendu in ((portee.portee_clients(ids), 0), (portee.Portee(portee.ADMIN), 0), (None, 0), ("systeme", 1)):
        with app.state.SessionLocal() as s:
            if p == "systeme":
                portee.declarer_systeme(s, "essai")
            elif p:
                portee.declarer(s, p)
            assert s.connection().exec_driver_sql(compte.text).scalar() == attendu, p


# ---------------------------------------------------------------- équipe prévenue, clés, conservation, destruction
def test_alertes_graves_annoncees_sans_nommer_personne(app, db, world, settings, partage):
    _astreinte(db)
    _un(app, db, partage)
    assert serveurs.annoncer(db, settings, utcnow()) == []                           # criticité moyenne : bandeau seulement
    ingest(app, partage, _alerte("099", "machine-secrete", "g1", ALERT_CRITICAL))
    db.rollback()
    n = serveurs.annoncer(db, settings, utcnow())
    db.commit()
    assert len(n) == 1 and "/a-attribuer" in n[0].content and "1" not in n[0].content.split("http")[0]
    assert not any(x in n[0].content for x in ("machine-secrete", "ACME", "DELTA"))
    assert serveurs.annoncer(db, settings, utcnow() + timedelta(minutes=20)) == []   # rien de nouveau : pas de rappel
    ingest(app, partage, _alerte("099", "machine-secrete", "g2", ALERT_CRITICAL))
    db.rollback()
    assert serveurs.annoncer(db, settings, utcnow() + timedelta(minutes=5)) == []
    assert len(serveurs.annoncer(db, settings, utcnow() + timedelta(minutes=20))) == 1
    db.commit()
    assert "a_attribuer" not in login(app, db, "client_acme").get("/api/v1/registre-notifications").text
    assert db.scalars(select(Notification).where(Notification.motif == "attribution")).first().ticket_id is None


def test_cle_partagee_reglee_par_l_admin(app, db, world, partage):
    adm = login(app, db, "admin")
    assert adm.post("/api/v1/admin/api-keys", json={"serveur": "https://autre.test:55000", "name": "x"}).status_code == 422
    assert adm.post("/api/v1/admin/api-keys", json={"serveur": API, "client": "ACME", "name": "x"}).status_code == 422
    assert adm.post("/api/v1/admin/api-keys", json={"name": "x"}).status_code == 422
    r = adm.get("/api/v1/admin/api-keys").json()
    assert r["serveurs"] == [{"serveur": API, "clients": ["ACME", "DELTA"], "retires": []}]
    k = next(x for x in r["items"] if x.get("serveur"))
    assert k["client"] is None and k["clients"] == ["ACME", "DELTA"] and k["managers"] == 1 and "key_hash" not in str(r)
    neuve = adm.post(f"/api/v1/admin/api-keys/{k['id']}/rotate").json()
    assert ingest(app, partage, _alerte()).status_code == 401 and ingest(app, neuve["key"], _alerte()).status_code == 201
    assert adm.post(f"/api/v1/admin/api-keys/{neuve['id']}/revoke").json()["revoked"] is True
    assert ingest(app, neuve["key"], _alerte(ident="z")).status_code == 401
    assert login(app, db, "manager").get("/api/v1/admin/api-keys").status_code == 403


def test_conservation_et_destruction_d_un_client(app, db, world, settings, partage):
    ident = _un(app, db, partage)
    acme = _tenant(db, "ACME")
    with pytest.raises(ValueError, match="active"):
        restitution.destroy_client(db, settings, acme, "test", dry_run=False, sans_export=True)
    db.rollback()
    plus_tard = utcnow() + timedelta(days=800)
    for t in db.scalars(select(Tenant)):
        t.conserver_contexte = False
    db.commit()
    retention.run(db, settings, plus_tard, "test", dry_run=False)
    assert len(_attente(db)) == 1                                                    # en attente : jamais purgée
    login(app, db, "manager").post("/api/v1/a-attribuer/ecarter", json={"ids": [ident], "motif": MOTIF})
    t = _tenant(db, "DELTA")
    t.conserver_contexte = True
    db.commit()
    retention.run(db, settings, plus_tard, "test", dry_run=False)
    db.commit()
    assert len(_attente(db)) == 1                                                    # peut-être à DELTA, qui garde tout
    r = login(app, db, "admin").post("/api/v1/admin/retention", json={"dry_run": True})
    assert r.status_code == 200, r.text
    with pytest.raises(ValueError, match="encore active"):
        restitution.destroy_client(db, settings, _tenant(db, "ACME"), "test", dry_run=False, sans_export=True)
    db.rollback()
    s = db.scalars(select(ServeurPartage)).one()
    s.revoked = True
    db.commit()
    comptes = restitution.destroy_client(db, settings, _tenant(db, "ACME"), "test", dry_run=False, sans_export=True)
    db.commit()
    assert comptes["alertes_a_attribuer"] == 1 and _attente(db) == []
    assert db.scalars(select(ServeurPartage)).one().clients == _tenant(db, "DELTA").id


# ---------------------------------------------------------------- une alerte en échec ne cache pas le sort des autres
def _attribuer(app, db, ids, client="DELTA"):
    return login(app, db, "manager").post("/api/v1/a-attribuer/attribuer", json={"ids": ids, "client": client})


@pytest.mark.parametrize("erreur,detail", [(RuntimeError("MARQUEUR"), "Erreur interne."),
                                           (OperationalError("SELECT MARQUEUR", {}, Exception("MARQUEUR")), "Base indisponible : réessayer.")])
def test_echec_au_milieu_d_un_lot_rend_le_sort_de_chaque_alerte(app, db, world, partage, monkeypatch, erreur, detail):
    ids = [_un(app, db, partage, i) for i in ("m1", "m2", "m3")]
    vrai, appels = serveurs.remettre, []

    def remettre(*a):
        appels.append(1)
        if len(appels) == 2:
            raise erreur
        return vrai(*a)

    monkeypatch.setattr(serveurs, "remettre", remettre)
    r = _attribuer(app, db, ids)
    assert r.status_code == 200 and "MARQUEUR" not in r.text
    items = r.json()["items"]
    base = isinstance(erreur, OperationalError)
    assert [x["status"] for x in items] == (["created", "echec", "echec"] if base else ["created", "echec", "merged"])
    assert items[1]["detail"] == detail and len(_attente(db)) == (2 if base else 1)
    assert audit.verify_chain(db) == (True, None)


def test_base_indisponible_des_la_premiere_alerte_503(app, db, world, partage, monkeypatch):
    ids = [_un(app, db, partage, "m1")]

    def remettre(*a):
        raise OperationalError("SELECT 1", {}, Exception("x"))

    monkeypatch.setattr(serveurs, "remettre", remettre)
    assert _attribuer(app, db, ids).status_code == 503 and len(_attente(db)) == 1


def test_alerte_illisible_en_base_ne_ferme_pas_la_liste(app, db, world, partage):
    a, b = _un(app, db, partage, "m1"), _un(app, db, partage, "m2")
    db.rollback()
    db.get(AlerteAAttribuer, a).payload = "{abîmé"
    db.commit()
    m = login(app, db, "manager")
    vues = {x["id"]: x["alerte"] for x in m.get("/api/v1/a-attribuer").json()["items"]}
    assert vues[a] is None and vues[b]["id"] == "m2"
    items = _attribuer(app, db, [a, b]).json()["items"]
    assert sorted(x["status"] for x in items) == ["created", "refusee"]
    assert m.post("/api/v1/a-attribuer/ecarter", json={"ids": [a], "motif": MOTIF}).json() == {"ecartees": 1}


def test_connexion_perdue_pendant_la_validation_resultat_incertain(app, db, world, partage, monkeypatch):
    ids = [_un(app, db, partage, i) for i in ("m1", "m2")]
    vrai = serveurs.remettre

    def remettre(s, *a):
        r, valider = vrai(s, *a), s.commit

        def commit():
            valider()
            raise OperationalError("COMMIT", {}, Exception("MARQUEUR"))
        s.commit = commit
        return r

    monkeypatch.setattr(serveurs, "remettre", remettre)
    r = _attribuer(app, db, ids)
    assert r.status_code == 200 and "MARQUEUR" not in r.text
    assert [x["detail"] for x in r.json()["items"]] == ["Résultat incertain : recharger la liste.", "Base indisponible : réessayer."]
    assert len(_attente(db)) == 1
