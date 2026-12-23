"""Réglages des règles pour un client en Wazuh 5 (ADR-0040, complément du 23/12/2026 ; PDIS IV.2.1.i, m, n, o,
IV.3.8.g) : aperçu de la règle, fichier, téléchargement, envoi par l'API Content Manager avec les garde-fous de l'envoi
4.x (indexeur dédié, compte d'écriture, accord écrit, décision d'un manager), essai avant mise en service, retour arrière.
L'indexeur est le faux indexeur local (tests/fake_wazuh5.py), dont le comportement a été relevé sur un indexeur Wazuh
5.0.0 (keryx/wazuh_regles5.py) ; tests/test_wazuh5_reel.py rejoue le circuit contre un vrai indexeur."""
import copy
import json
import os

import pytest
from sqlalchemy import select, update

from keryx.api import create_app
from keryx.models import AuditEntry, EnvoiRegles, RawAlert, Tenant, Ticket

from .conftest import login
from .fake_wazuh5 import ECRITURE, LECTURE, FakeWazuh5, evenement, regle_ssh
from .fake_wazuh_api import FakeWazuhApi
from .test_reglages import MOTIF, _statut, _tickets

R1 = "e63e191b-0f58-4770-8d8b-9ede89eda4e4"          # règle personnalisée (espaces Draft, Test et Custom)
R1_ALERTES = "6fa2e5cf-90e9-4c8d-a6a2-ac183c1f1c2c"  # sa copie Security Analytics : l'identifiant vu dans les alertes
STD = "6c47af5a-cb11-52de-b1e4-55daec23d704"         # règle fournie par Wazuh (espace Standard)
ACCORD = "Accord écrit du 20/12/2026, réf. ACME-2026-17"


@pytest.fixture
def w5(tmp_path):
    d = tmp_path / "w5"
    d.mkdir()
    fake = FakeWazuh5(d).start()
    fake.ajouter(regle_ssh(R1), copie=R1_ALERTES)
    fake.ajouter(regle_ssh(STD), espaces=("standard",))
    yield fake
    fake.stop()


@pytest.fixture
def papp(settings):
    settings.wazuh_allow_loopback = True
    return create_app(settings)


def _client_v5(app, db, world, fake, client="ACME", ecriture=False, dedie=False, adm=None):
    adm = adm or login(app, db, "admin")
    corps = {"wazuh_indexer_url": fake.url, "wazuh_indexer_user": LECTURE[0], "wazuh_indexer_password": LECTURE[1],
             "wazuh_ca_pem": fake.ca_pem, "wazuh_indexer_source": f"manager:manager-{client.lower()}"}
    if ecriture:
        corps |= {"wazuh_api_url": "https://127.0.0.1:55000", "wazuh_regles_accord": ACCORD,
                  "wazuh_regles_user": ECRITURE[0], "wazuh_regles_password": ECRITURE[1]}
    r = adm.patch(f"/api/v1/admin/clients/{client}", json=corps)
    assert r.status_code == 200, r.text
    t = db.get(Tenant, world["tenants"][client].id)
    db.refresh(t)
    t.wazuh_manager_version = "5.0.0"                 # relevée par le parc sur un vrai manager
    if dedie:
        t.wazuh_manager_dedie = True
    db.commit()
    return adm


def _creer(c, rule_id=R1, client="ACME", **champs):
    corps = {"client": client, "rule_id": rule_id, "type": "exception", "origine": "faux_positifs", "motif": MOTIF,
             "definition": {"agents": ["srv-002"]}, **champs}
    return c.post("/api/v1/reglages", json=corps)


def _valider(a, m, ref):
    assert _statut(a, ref, "propose").status_code == 200
    r = _statut(m, ref, "valide")
    assert r.status_code == 200, r.text


def _pret(app, db, world, alert, fake, **definition):
    """Indexeur dédié, compte d'écriture, une exception validée (srv-002 par défaut) sur la règle R1."""
    _tickets(app, world, alert, n=3)                  # agents connus : srv-001 à srv-003
    _client_v5(app, db, world, fake, ecriture=True, dedie=True)
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    assert _creer(a, definition=definition or {"agents": ["srv-002"]}).status_code == 201
    _valider(a, m, "ACME-R1")
    return a, m


def test_apercu_fichier_et_telechargement(papp, db, world, alert, w5):
    _tickets(papp, world, alert, n=2)
    _client_v5(papp, db, world, w5)
    a, m = login(papp, db, "analyst_acme"), login(papp, db, "manager")
    # La règle n'a produit aucun ticket dans Keryx : elle est connue par l'indexeur du client.
    assert _creer(a, rule_id="00000000-0000-4000-8000-000000000000").status_code == 422
    assert _creer(a).status_code == 201
    p = a.get("/api/v1/reglages/ACME-R1/wazuh").json()
    assert p["format"] == "wazuh5_sigma" and p["disponible"] and p["generable"] and p["fichier"] == "keryx_ACME_wazuh5.json"
    assert not p["dans_fichier"] and p["regle_id"] == R1 and p["partage"]                 # indexeur partagé par défaut
    doc = json.loads(p["regle"])["resource"]
    assert doc["detection"]["keryx_ACME_R1"] == {"wazuh.agent.name": ["srv-002"]}        # agent connu du client
    assert doc["detection"]["condition"] == "(1 of selection_*) and not keryx_ACME_R1"
    # Règle fournie par Wazuh, puis règle 4.x et nouvelle règle : pas de règle générée, avec la raison.
    assert _creer(a, rule_id=STD).status_code == 201
    assert _creer(a, rule_id="5712").status_code == 201                                   # connue par ses tickets
    assert _creer(a, rule_id=None, type="nouvelle_regle", definition={"description": "Hors horaires"}).status_code == 201
    raisons = [a.get(f"/api/v1/reglages/ACME-R{n}/wazuh").json() for n in (2, 3, 4)]
    assert all(x["disponible"] and not x["generable"] and x["regle"] is None for x in raisons)
    assert "espace Standard" in raisons[0]["raison"] and "UUID" in raisons[1]["raison"] and "à la main" in raisons[2]["raison"]
    for n in (1, 2, 3, 4):
        _valider(a, m, f"ACME-R{n}")
    f = a.get("/api/v1/fichier-regles/ACME").json()
    assert f["format"] == "wazuh5_sigma" and f["nom"] == "keryx_ACME_wazuh5.json" and f["version_wazuh"] == "5.0.0"
    assert [x["ref"] for x in f["inclus"]] == ["ACME-R1"] and [x["ref"] for x in f["exclus"]] == ["ACME-R2", "ACME-R3", "ACME-R4"]
    assert f["regles"] == [{"id": R1, "rule_id": R1, "titre": "SSH root login via password authentication",
                            "reglages": ["ACME-R1"], "retrait": False, "a_jour": False}]
    assert f["version_suggeree"] == f"keryx_ACME_wazuh5.json {f['sha256'][:12]}"
    r = a.get("/api/v1/fichier-regles/ACME/telecharger")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert r.headers["x-keryx-sha256"] == f["sha256"] and r.text == f["contenu"]
    req = json.loads(r.text)["regles"][0]["requete"]
    assert req["methode"] == "PUT" and req["chemin"].endswith(f"/rules/{R1}") and req["corps"]["resource"] == doc
    db.rollback()
    e = db.scalars(select(AuditEntry).where(AuditEntry.action == "reglage.export_wazuh")).one()
    assert e.details["format"] == "wazuh5_sigma" and e.details["reglages"] == ["ACME-R1"] and e.details["sha256"] == f["sha256"]
    # Keryx n'a rien écrit : seul le compte de lecture a servi, pour des recherches.
    assert {(x[0], x[2]) for x in w5.journal} == {("POST", "lecture")} and w5.en("custom", R1) == regle_ssh(R1)
    # Dépôt à la main puis déclaration : la version du client est celle du fichier.
    assert _statut(a, "ACME-R1", "deploye", version_regles=f["version_suggeree"]).status_code == 200


def test_identifiant_des_alertes_et_indexeur_illisible(papp, db, world, alert, w5):
    _tickets(papp, world, alert, n=2)
    _client_v5(papp, db, world, w5)
    a, m = login(papp, db, "analyst_acme"), login(papp, db, "manager")
    # Les alertes d'une règle Custom portent l'identifiant de sa copie Security Analytics : même règle.
    assert _creer(a, rule_id=R1_ALERTES).status_code == 201
    assert _creer(a, rule_id=R1, definition={"ips": ["10.0.0.0/8"]}).status_code == 201
    for n in (1, 2):
        _valider(a, m, f"ACME-R{n}")
    f = a.get("/api/v1/fichier-regles/ACME").json()
    assert len(f["regles"]) == 1 and f["regles"][0]["id"] == R1 and f["regles"][0]["reglages"] == ["ACME-R1", "ACME-R2"]
    w5.sap_interdit = True
    p = a.get("/api/v1/reglages/ACME-R1/wazuh").json()
    assert not p["disponible"] and ".opensearch-sap-custom-rules-config" in p["raison"]
    assert a.get("/api/v1/fichier-regles/ACME").status_code == 502
    # Compte de lecture refusé, puis indexeur non configuré : la raison, jamais une erreur interne.
    w5.comptes.pop(LECTURE[0])
    assert "refuse le compte de lecture" in a.get("/api/v1/reglages/ACME-R2/wazuh").json()["raison"]
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    t.wazuh_indexer_url = None
    db.commit()
    p = a.get("/api/v1/reglages/ACME-R2/wazuh").json()
    assert not p["disponible"] and "indexeur Wazuh non configurée" in p["raison"]
    assert a.get("/api/v1/fichier-regles/ACME").status_code == 409


def test_cloisonnement_et_roles(papp, db, world, alert, w5):
    _tickets(papp, world, alert, n=2)
    _tickets(papp, world, alert, client="DELTA", n=1)
    adm = _client_v5(papp, db, world, w5)
    _client_v5(papp, db, world, w5, client="DELTA", adm=adm)
    a, m, d = login(papp, db, "analyst_acme"), login(papp, db, "manager"), login(papp, db, "analyst_delta")
    client = login(papp, db, "client_acme")
    assert _creer(a).status_code == 201
    _valider(a, m, "ACME-R1")
    assert d.get("/api/v1/reglages/ACME-R1/wazuh").status_code == 404
    for chemin in ("/api/v1/fichier-regles/ACME", "/api/v1/fichier-regles/ACME/telecharger", "/api/v1/envoi-regles/ACME"):
        assert d.get(chemin).status_code == 404
        assert adm.get(chemin).status_code == 403 and client.get(chemin).status_code == 403
    # La règle de l'indexeur commun porte l'exception d'ACME : l'équipe de DELTA, qui ne suit pas ACME, ne la voit pas.
    en_service = json.loads(a.get("/api/v1/reglages/ACME-R1/wazuh").json()["regle"])["resource"]
    w5.ajouter({**en_service, "id": R1}, copie=R1_ALERTES)
    assert _creer(d, client="DELTA", definition={"ips": ["192.0.2.0/24"]}).status_code == 201
    p = d.get("/api/v1/reglages/DELTA-R1/wazuh").json()
    assert not p["generable"] and "autre client" in p["raison"] and "srv-002" not in json.dumps(p)
    # Le manager, qui suit les deux clients, obtient la règle avec les deux exceptions.
    p = m.get("/api/v1/reglages/DELTA-R1/wazuh").json()
    assert p["generable"] and "keryx_ACME_R1" in p["regle"] and "keryx_DELTA_R1" in p["regle"]


def test_envoi_essai_mise_en_service_et_retour(papp, db, world, alert, w5):
    a, m = _pret(papp, db, world, alert, w5)
    etat = a.get("/api/v1/envoi-regles/ACME").json()
    assert etat["disponible"] and etat["fichier"] == "keryx_ACME_wazuh5.json" and etat["format"] == "wazuh5_sigma"
    assert a.post("/api/v1/envoi-regles/ACME").status_code == 403                 # décision d'un manager
    r = m.post("/api/v1/envoi-regles/ACME")
    assert r.status_code == 201, r.text
    e = r.json()
    assert e["statut"] == "depose" and e["reglages"] == ["ACME-R1"] and e["essai"]["relues"] == 1
    assert e["essai"]["sans_alerte"] == ["ACME-R1"] and e["version_wazuh"] == "5.0.0"
    # En espace Test seulement : la règle en service est intacte, le réglage n'est pas déployé.
    assert "keryx_ACME_R1" in w5.en("test", R1)["detection"] and w5.en("custom", R1) == regle_ssh(R1)
    assert a.get("/api/v1/reglages/ACME-R1").json()["statut"] == "valide"
    assert m.post("/api/v1/envoi-regles/ACME").status_code == 409                 # un envoi attend sa mise en service
    assert a.post(f"/api/v1/envoi-regles/ACME/{e['id']}/recharger").status_code == 403
    r = m.post(f"/api/v1/envoi-regles/ACME/{e['id']}/recharger")
    assert r.status_code == 200, r.text
    assert r.json()["statut"] == "recharge" and r.json()["deployes"] == ["ACME-R1"]
    assert not detecte_en_service(w5, evenement("srv-002")) and detecte_en_service(w5, evenement("srv-001"))
    g = a.get("/api/v1/reglages/ACME-R1").json()
    assert g["statut"] == "deploye" and g["version_regles"] == f"keryx_ACME_wazuh5.json {e['sha256'][:12]}"
    etat = a.get("/api/v1/envoi-regles/ACME").json()
    assert etat["a_jour"] and etat["sha256_courant"] == e["sha256"]                # même fichier avant et après
    assert a.get("/api/v1/fichier-regles/ACME").json()["regles"][0]["a_jour"]
    # Retour arrière : la règle d'avant revient en service, le réglage repasse en « validé ».
    r = m.post(f"/api/v1/envoi-regles/ACME/{e['id']}/annuler")
    assert r.status_code == 200 and r.json()["statut"] == "annule"
    for espace in ("draft", "test", "custom"):
        assert {k: v for k, v in w5.en(espace, R1).items() if k != "metadata"} == \
            {k: v for k, v in regle_ssh(R1).items() if k != "metadata"}
        assert w5.en(espace, R1)["metadata"]["references"] == regle_ssh(R1)["metadata"]["references"]
    assert a.get("/api/v1/reglages/ACME-R1").json()["statut"] == "valide"
    db.rollback()
    actions = [x.action for x in db.scalars(select(AuditEntry).where(AuditEntry.action.like("reglage.%wazuh")).order_by(AuditEntry.seq))]
    assert actions == ["reglage.envoi_wazuh", "reglage.recharge_wazuh", "reglage.retour_wazuh"]
    envoi = db.scalars(select(AuditEntry).where(AuditEntry.action == "reglage.envoi_wazuh")).one().details
    assert envoi["format"] == "wazuh5_sigma" and envoi["regles"] == [R1] and ECRITURE[1] not in json.dumps(envoi)
    # Seul le compte d'écriture a écrit, et seulement par l'API Content Manager.
    ecritures = {(x[0], x[1]) for x in w5.journal if x[0] != "POST" or "_search" not in x[1]}
    assert ecritures == {("PUT", f"/_plugins/_content_manager/rules/{R1}"), ("POST", "/_plugins/_content_manager/promote")}
    assert all(x[2] == "ecriture" for x in w5.journal if x[1].startswith("/_plugins"))


def detecte_en_service(fake, ev) -> bool:
    from .fake_wazuh5 import detecte
    return detecte(fake.en("custom", R1), ev)


def test_garde_fous_de_l_envoi(papp, db, world, alert, w5):
    _tickets(papp, world, alert, n=3)
    adm = _client_v5(papp, db, world, w5)
    a, m = login(papp, db, "analyst_acme"), login(papp, db, "manager")
    assert _creer(a).status_code == 201
    _valider(a, m, "ACME-R1")
    etat = a.get("/api/v1/envoi-regles/ACME").json()
    assert not etat["disponible"] and len(etat["raisons"]) == 3                    # partagé, accord, compte
    assert "indexeur dédié" in etat["raisons"][0]
    assert m.post("/api/v1/envoi-regles/ACME").status_code == 409
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    t.wazuh_manager_dedie = True
    db.commit()
    assert "Accord écrit" in m.post("/api/v1/envoi-regles/ACME").json()["detail"]
    _client_v5(papp, db, world, w5, ecriture=True, dedie=True, adm=adm)
    assert a.get("/api/v1/envoi-regles/ACME").json()["disponible"]
    # Un autre client lit le même indexeur : tenu pour partagé malgré la déclaration.
    _client_v5(papp, db, world, w5, client="DELTA", adm=adm)
    r = m.post("/api/v1/envoi-regles/ACME")
    assert r.status_code == 409 and "même indexeur" in r.json()["detail"]
    assert not any(x[2] == "ecriture" for x in w5.journal)                         # rien n'a été présenté à l'indexeur
    # Adresse de l'indexeur changée : le compte d'écriture, qui y est présenté, est effacé.
    assert adm.patch("/api/v1/admin/clients/DELTA", json={"wazuh_indexer_url": None}).status_code == 200
    assert adm.patch("/api/v1/admin/clients/ACME", json={
        "wazuh_indexer_url": "https://127.0.0.2:9200", "wazuh_indexer_user": LECTURE[0],
        "wazuh_indexer_password": LECTURE[1]}).status_code == 200
    c = next(x for x in adm.get("/api/v1/admin/clients").json()["items"] if x["key"] == "ACME")
    assert not c["wazuh_regles_credentials_set"]
    db.rollback()
    assert db.scalars(select(AuditEntry).where(AuditEntry.action == "client.update").order_by(AuditEntry.seq.desc())
                      ).first().details["wazuh"]["identifiants_regles"] == "effaces"


def test_modification_en_preparation_et_promotion_refusee(papp, db, world, alert, w5):
    a, m = _pret(papp, db, world, alert, w5)
    # Quelqu'un prépare une modification de la règle dans Wazuh : Keryx ne l'emporte pas.
    brouillon = copy.deepcopy(regle_ssh(R1))
    brouillon["level"] = "high"
    w5.regles[("draft", R1)] = brouillon
    e = m.post("/api/v1/envoi-regles/ACME").json()
    assert e["statut"] == "erreur" and "modification en préparation" in e["message"]
    assert w5.en("draft", R1) == brouillon and not any(x[0] == "PUT" for x in w5.journal)
    w5.regles[("draft", R1)] = regle_ssh(R1)
    # La promotion vers l'espace Test échoue : l'espace Draft est remis, l'erreur est dite.
    w5.refuser_promotion = "draft"
    e = m.post("/api/v1/envoi-regles/ACME").json()
    assert e["statut"] == "erreur" and "Promotion depuis l'espace draft refusée" in e["message"]
    assert "N'ONT PAS pu être remises" in e["message"]
    assert "keryx_ACME_R1" not in w5.en("draft", R1)["detection"] and w5.en("custom", R1) == regle_ssh(R1)
    # La mise en service échoue : l'envoi reste à mettre en service, rien n'est déclaré déployé.
    w5.refuser_promotion = "test"
    e = m.post("/api/v1/envoi-regles/ACME").json()
    assert e["statut"] == "depose"
    assert m.post(f"/api/v1/envoi-regles/ACME/{e['id']}/recharger").status_code == 502
    assert a.get("/api/v1/reglages/ACME-R1").json()["statut"] == "valide" and w5.en("custom", R1) == regle_ssh(R1)
    # L'espace Test a changé depuis l'essai : la mise en service est refusée.
    w5.refuser_promotion = None
    w5.regles[("test", R1)] = brouillon
    r = m.post(f"/api/v1/envoi-regles/ACME/{e['id']}/recharger")
    assert r.status_code == 409 and "n'est plus, dans l'espace Test" in r.json()["detail"]
    db.rollback()
    assert db.scalars(select(EnvoiRegles.verrou)).all() == [None, None, None]


@pytest.mark.skipif(bool(os.environ.get("KERYX_TEST_PG_URL")),
                    reason="tickets.rule_id fait 32 caractères : l'ingestion Wazuh 5 (UUID) n'existe pas encore")
def test_essai_sur_les_evenements_conserves(papp, db, world, alert, w5):
    a, m = _pret(papp, db, world, alert, w5)
    # Événements Wazuh 5 conservés (ce que gardera l'ingestion Wazuh 5) : srv-002 est visé, srv-001 et srv-003 non.
    for agent in ("srv-001", "srv-002", "srv-003"):
        t = db.scalars(select(Ticket).where(Ticket.agent_name == agent)).one()
        ev = evenement(agent)
        ev["wazuh"]["rule"] = {"id": R1_ALERTES, "level": "medium"}
        db.execute(update(Ticket).where(Ticket.id == t.id).values(rule_id=R1))
        db.execute(update(RawAlert).where(RawAlert.ticket_id == t.id).values(payload=json.dumps(ev)))
    db.commit()
    e = m.post("/api/v1/envoi-regles/ACME").json()
    assert e["statut"] == "depose" and e["essai"]["rejouees"] == 3 and e["essai"]["ok"] == 3 and e["essai"]["ko"] == 0
    assert {(d["agent"], d["vise"], d["verdict"]) for d in e["essai"]["details"]} == {
        ("srv-001", False, "ok"), ("srv-002", True, "ok"), ("srv-003", False, "ok")}
    assert m.post(f"/api/v1/envoi-regles/ACME/{e['id']}/annuler").json()["statut"] == "annule"
    # L'indexeur n'applique pas l'exception à l'événement visé : essai refusé, règles d'avant remises.
    w5.sourd = True
    e = m.post("/api/v1/envoi-regles/ACME").json()
    assert e["statut"] == "refuse" and e["essai"]["ko"] == 1 and "remises" in e["message"]
    assert "keryx_ACME_R1" not in w5.en("test", R1)["detection"] and "keryx_ACME_R1" not in w5.en("draft", R1)["detection"]
    assert m.post(f"/api/v1/envoi-regles/ACME/{e['id']}/recharger").status_code == 409


def test_reglage_abandonne_apres_deploiement_retire_de_la_regle(papp, db, world, alert, w5):
    a, m = _pret(papp, db, world, alert, w5)
    e = m.post("/api/v1/envoi-regles/ACME").json()
    assert m.post(f"/api/v1/envoi-regles/ACME/{e['id']}/recharger").status_code == 200
    assert _statut(m, "ACME-R1", "valide", motif="Retiré : la tâche a été corrigée.").status_code == 200
    assert _statut(m, "ACME-R1", "abandonne", motif="Remplacé par un autre réglage.").status_code == 200
    f = a.get("/api/v1/fichier-regles/ACME").json()
    assert f["inclus"] == [] and f["regles"] == [{"id": R1, "rule_id": R1, "titre": "SSH root login via password authentication",
                                                 "reglages": [], "retrait": True, "a_jour": False}]
    e = m.post("/api/v1/envoi-regles/ACME").json()
    assert e["statut"] == "depose" and e["reglages"] == []
    assert m.post(f"/api/v1/envoi-regles/ACME/{e['id']}/recharger").json()["statut"] == "recharge"
    assert "keryx_ACME_R1" not in w5.en("custom", R1)["detection"]
    assert w5.en("custom", R1)["metadata"]["references"] == regle_ssh(R1)["metadata"]["references"]
    f = a.get("/api/v1/fichier-regles/ACME").json()
    assert f["contenu"] == "" and f["regles"] == []
    assert a.get("/api/v1/fichier-regles/ACME/telecharger").status_code == 409


def test_parc_releve_sur_un_manager_wazuh5(papp, db, world, tmp_path):
    """Un manager Wazuh 5 n'a plus le champ node_name ni d'agent 000 : Keryx ne demande ce champ qu'à un manager 4.x
    (ADR-0047). La version lue choisit aussi le générateur de règles."""
    d = tmp_path / "api"
    d.mkdir()
    api = FakeWazuhApi(d).start()
    api.version = "5.0.0"
    try:
        adm = login(papp, db, "admin")
        assert adm.patch("/api/v1/admin/clients/ACME", json={
            "wazuh_api_url": api.url, "wazuh_api_user": "keryx-lecture", "wazuh_api_password": "S3cret-api-de-test!",
            "wazuh_ca_pem": api.ca_pem}).status_code == 200
        api.comptes["keryx-lecture"] = "S3cret-api-de-test!"
        assert login(papp, db, "analyst_acme").post("/api/v1/parc/ACME/refresh").status_code == 200
        db.rollback()
        t = db.get(Tenant, world["tenants"]["ACME"].id)
        db.refresh(t)
        assert t.wazuh_agents_error is None and t.wazuh_manager_version == "5.0.0"
        demandes = [r["path"] for r in api.requests if r["path"].startswith("/agents")]
        assert demandes and all("node_name" not in p for p in demandes)
    finally:
        api.stop()


def test_parc_manager_wazuh5_dont_la_version_n_est_pas_lue(papp, db, world, tmp_path):
    """Version illisible : le champ node_name est demandé comme à un manager 4.x, le manager 5 le refuse (400, erreur
    1724) et Keryx refait la demande sans lui au lieu d'échouer (ADR-0047)."""
    d = tmp_path / "api"
    d.mkdir()
    api = FakeWazuhApi(d).start()
    api.mode = "v5_sans_version"
    try:
        adm = login(papp, db, "admin")
        assert adm.patch("/api/v1/admin/clients/ACME", json={
            "wazuh_api_url": api.url, "wazuh_api_user": "keryx-lecture", "wazuh_api_password": "S3cret-api-de-test!",
            "wazuh_ca_pem": api.ca_pem}).status_code == 200
        api.comptes["keryx-lecture"] = "S3cret-api-de-test!"
        assert login(papp, db, "analyst_acme").post("/api/v1/parc/ACME/refresh").status_code == 200
        db.rollback()
        t = db.get(Tenant, world["tenants"]["ACME"].id)
        db.refresh(t)
        assert t.wazuh_agents_error is None
        demandes = [r["path"] for r in api.requests if r["path"].startswith("/agents")]
        assert "node_name" in demandes[0] and any("node_name" not in p for p in demandes[1:])
    finally:
        api.stop()
