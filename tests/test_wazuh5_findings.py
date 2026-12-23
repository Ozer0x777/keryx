"""Réception des alertes de Wazuh 5 : normalisation, niveaux, lecture des findings dans l'indexeur. [ADR-0047]

[PDIS IV.2.1.w contenu du ticket ; IV.2.1.aa contexte rattaché ; IV.2.1.bb registre par client ; IV.3.8.g cloisonnement ;
IV.3.9.c journalisation] L'indexeur est le faux indexeur local (tests/fake_indexer.py), dont les findings ont la forme
relevée sur un Wazuh 5.0.0 : ces tests ne remplacent pas un essai sur un vrai Wazuh 5 (tests/test_wazuh5_reel.py).
"""
import copy
import datetime as dt
import json

import pytest
from sqlalchemy import select

from keryx import alerte_wazuh, wazuh_findings
from keryx import wazuh_context as wz
from keryx.api import create_app
from keryx.models import AlerteEcartee, AuditEntry, RawAlert, RegleClient, Tenant, Ticket, WazuhAgent
from keryx.severity import criticite_wazuh5, importance_equipement

from .conftest import ALERT_SSH_BRUTEFORCE, creer_compte, ingest, login
from .fake_indexer import PASSWORD, RULE5_SSH, USER, FakeIndexer, event5, finding5

RULE_B, RULE_C = "30a6422e-512b-55a6-b941-b4002edfd99c", "504ecf85-940b-5892-b8fc-a2e17b096b67"


def il_y_a(secondes: float) -> dt.datetime:
    """Date relative au moment de l'appel : la suite complète tourne longtemps après le chargement du module."""
    return dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=secondes)


@pytest.fixture
def indexer(tmp_path):
    d = tmp_path / "indexeur"
    d.mkdir()
    fake = FakeIndexer(d, docs=[]).start()
    yield fake
    fake.stop()


@pytest.fixture
def wapp(settings):
    settings.wazuh_allow_loopback = True
    return create_app(settings)


def regler(app, db, fake, client="ACME", source="groupe:acme", activer=True):
    adm = login(app, db, "admin")
    r = adm.patch(f"/api/v1/admin/clients/{client}", json={
        "wazuh_indexer_url": fake.url, "wazuh_indexer_user": USER, "wazuh_indexer_password": PASSWORD,
        "wazuh_ca_pem": fake.ca_pem, "wazuh_indexer_source": source})
    assert r.status_code == 200, r.text
    if activer:
        r = adm.patch(f"/api/v1/admin/clients/{client}", json={"wazuh5_ingestion": True})
        assert r.status_code == 200, r.text
    return adm


def passer(app, world, client="ACME", **reglages):
    s = app.state.settings
    for k, v in reglages.items():
        setattr(s, k, v)
    return wazuh_findings.relever_client(app.state.SessionLocal, s, app.state.box, world["tenants"][client].id)


def frais(db):
    db.rollback()
    db.expire_all()


def tickets(db, client=None):
    frais(db)
    q = select(Ticket).order_by(Ticket.seq)
    return [t for t in db.scalars(q) if client is None or t.ref.startswith(client + "-")]


def audits(db, action):
    frais(db)
    return db.scalars(select(AuditEntry).where(AuditEntry.action == action).order_by(AuditEntry.seq)).all()


# ---------------------------------------------------------------- normalisation et niveaux
def test_un_finding_devient_la_meme_structure_qu_une_alerte_4x():
    f = finding5(il_y_a(60), "mrSB1Jjc7K-2ZznNpqVfZA", "high")
    a = alerte_wazuh.lire(f)
    assert a.format == "5" and a.wazuh_id == "mrSB1Jjc7K-2ZznNpqVfZA" and a.rule_id == RULE5_SSH
    assert a.niveau_origine == "high" and a.niveau == 10 and a.espace == "standard"
    assert a.agent_id == "001" and a.agent_name == "srv-essai-01" and a.agent_ip == "10.20.0.11"
    assert a.description.startswith("SSH root login") and a.collecteur == "essaiw5/node01"
    assert a.groupes == ["linux"]                       # ni le niveau ni les étiquettes ATT&CK, qui ont leur champ
    assert a.mitre["id"] == ["T1021", "T1078", "T1021.004"] and "Initial Access" in a.mitre["tactic"]
    assert a.emplacement == "/var/log/auth.log" and "Accepted password" in a.journal
    # Le document sans son enveloppe (rejoué par l'API d'ingestion) se lit de la même façon, sans identifiant.
    nu = alerte_wazuh.lire(f["_source"])
    assert nu.wazuh_id is None and nu.rule_id == a.rule_id and nu.niveau_origine == "high"
    v4 = alerte_wazuh.lire(copy.deepcopy(ALERT_SSH_BRUTEFORCE))
    assert v4.format == "4" and v4.niveau == 10 and v4.niveau_origine == "10" and v4.importance_label == "sensible"


def test_findings_invalides_refuses_avec_un_motif():
    f = finding5(il_y_a(60), "a")
    for casse, motif in ((lambda s: s["wazuh"]["rule"].pop("id"), "wazuh.rule.id"),
                         (lambda s: s["wazuh"]["rule"].update(level="urgent"), "wazuh.rule.level"),
                         (lambda s: s["wazuh"]["rule"].update(level=12), "wazuh.rule.level")):
        g = copy.deepcopy(f)
        casse(g["_source"])
        with pytest.raises(alerte_wazuh.AlertRejected, match=motif):
            alerte_wazuh.lire(g)


def test_echelle_de_wazuh5_et_seuil_d_entree():
    """Décision B : critical = Critique, high = Moyenne, medium = Faible ; low et informational sans ticket."""
    assert [criticite_wazuh5(n) for n in ("informational", "low", "medium", "high", "critical")] == \
        [None, None, "Faible", "Moyenne", "Critique"]
    assert criticite_wazuh5("low", "low") == "Faible" and criticite_wazuh5("informational", "low") is None
    assert criticite_wazuh5("inconnu") is None


def test_finding_recu_par_l_api_d_ingestion(app, db, world):
    """Un finding poussé sur POST /ingest/wazuh est reconnu à son format : la clé reste celle du client."""
    f = finding5(il_y_a(30), "x1", "critical", rule_id=RULE_C, title="Critical severity vulnerability detected")
    r = ingest(app, world["keys"]["ACME"], f["_source"])
    assert r.status_code == 201, r.text
    t = tickets(db)[0]
    assert t.ref == "ACME-1" and t.criticite_initiale == "Critique" and t.rule_niveau == "critical" and t.rule_level == 14
    assert t.format_alerte == "5" and t.rule_id == RULE_C and t.agent_name == "srv-essai-01"
    assert {m["id"] for m in t.mitre} >= {"T1078"} and t.mitre_source == "wazuh"
    assert ingest(app, world["keys"]["ACME"], finding5(il_y_a(20), "x2", "low", rule_id=RULE_B)["_source"]).json()["status"] == "ignored"
    vue = login(app, db, "analyst_acme").get("/api/v1/tickets/ACME-1").json()
    assert vue["rule"]["niveau"] == "critical" and vue["rule"]["format"] == "5" and vue["rule"]["level"] == 14
    frais(db)
    assert db.get(Tenant, world["tenants"]["ACME"].id).wazuh_format_vu == "5"
    # Une alerte 4.x du même client reste reçue comme avant (les deux versions en parallèle, décision F).
    assert ingest(app, world["keys"]["ACME"], copy.deepcopy(ALERT_SSH_BRUTEFORCE)).status_code == 201
    t4 = tickets(db)[1]
    assert t4.format_alerte == "4" and t4.rule_niveau == "10" and t4.criticite_initiale == "Moyenne"


def test_criticite_imposee_et_mitre_sur_l_identifiant_de_regle_wazuh5(app, db, world):
    """Décision E : la criticité imposée par règle porte sur l'identifiant tel qu'il arrive dans le finding (36 car.)."""
    m = login(app, db, "manager")
    r = m.put("/api/v1/politique/criticite-regles", json={"regle": RULE5_SSH, "criticite": "Élevée", "clients": ["ACME"]})
    assert r.status_code == 200, r.text
    assert ingest(app, world["keys"]["ACME"], finding5(il_y_a(30), "x1", "medium")["_source"]).status_code == 201
    assert tickets(db)[0].criticite_initiale == "Élevée"
    frais(db)
    regle = db.scalars(select(RegleClient).where(RegleClient.rule_id == RULE5_SSH)).one()
    assert regle.niveau_texte == "medium" and regle.espace == "standard" and regle.niveau == 7


# ---------------------------------------------------------------- activation par l'Admin
def test_activation_reservee_a_l_admin_tracee_et_refusee_sans_indexeur(wapp, db, world, indexer):
    adm = login(wapp, db, "admin")
    r = adm.patch("/api/v1/admin/clients/ACME", json={"wazuh5_ingestion": True})
    assert r.status_code == 422 and "indexeur" in r.json()["detail"]
    for qui in ("manager", "analyst_acme", "client_acme"):
        assert login(wapp, db, qui).patch("/api/v1/admin/clients/ACME", json={"wazuh5_ingestion": True}).status_code == 403
    regler(wapp, db, indexer)
    vue = next(c for c in adm.get("/api/v1/admin/clients").json()["items"] if c["key"] == "ACME")
    assert vue["wazuh5"]["active"] is True and vue["wazuh5"]["curseur"] and vue["wazuh5"]["erreur"] is None
    trace = audits(db, "client.update")[-1]
    assert trace.details["wazuh5_ingestion"] is True and trace.actor == "admin"
    assert PASSWORD not in json.dumps(vue)
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh5_ingestion": False}).json()["wazuh5"]["active"] is False
    assert passer(wapp, world) == {} and indexer.requests == []


def test_source_obligatoire_sur_un_indexeur_partage(wapp, db, world, indexer):
    """Deux clients sur le même indexeur : la lecture est refusée tant que chacun n'a pas sa source [PDIS IV.3.8.g]."""
    adm = regler(wapp, db, indexer, "ACME", source=None, activer=False)
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh5_ingestion": True}).status_code == 200   # seul sur l'indexeur
    r = adm.patch("/api/v1/admin/clients/DELTA", json={
        "wazuh_indexer_url": indexer.url, "wazuh_indexer_user": USER, "wazuh_indexer_password": PASSWORD,
        "wazuh_ca_pem": indexer.ca_pem})
    assert r.status_code == 422 and "source" in r.json()["detail"]
    # Une source « manager » ne borne rien en Wazuh 5 : refusée à l'activation.
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh5_ingestion": False}).status_code == 200
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_indexer_source": "manager:wazuh-01"}).status_code == 200
    r = adm.patch("/api/v1/admin/clients/ACME", json={"wazuh5_ingestion": True})
    assert r.status_code == 422 and "cluster" in r.json()["detail"]
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_indexer_source": "groupe:default"}).status_code == 422
    frais(db)
    assert db.get(Tenant, world["tenants"]["ACME"].id).wazuh5_ingestion is False


# ---------------------------------------------------------------- lecture
def test_lecture_des_findings_tickets_dedoublonnage_et_curseur(wapp, db, world, indexer):
    regler(wapp, db, indexer)
    indexer.docs += [
        finding5(il_y_a(50), "f-info", "informational", rule_id="r-info"),
        finding5(il_y_a(40), "f-low", "low", rule_id="r-low"),
        finding5(il_y_a(30), "f-medium", "medium"),
        finding5(il_y_a(20), "f-high", "high", rule_id=RULE_B, name="pc-essai-02", agent="002"),
        finding5(il_y_a(10), "f-critical", "critical", rule_id=RULE_C),
    ]
    bilan = passer(wapp, world)
    assert bilan["lus"] == 3 and bilan["created"] == 3 and "erreur" not in bilan
    ts = tickets(db)
    assert [(t.ref, t.criticite_initiale, t.rule_niveau) for t in ts] == [
        ("ACME-1", "Faible", "medium"), ("ACME-2", "Moyenne", "high"), ("ACME-3", "Critique", "critical")]
    assert all(t.format_alerte == "5" for t in ts)
    # La requête : index des findings, niveaux admis, source du client, tri stable ; jamais un index d'alertes 4.x.
    req = indexer.requests[0]
    assert req["path"].startswith("/wazuh-findings-v5-*/_search")
    corps = json.loads(req["body"])
    filtres = corps["query"]["bool"]["filter"]
    assert {"terms": {"wazuh.rule.level": ["medium", "high", "critical"]}} in filtres
    assert {"term": {"wazuh.agent.groups": "acme"}} in filtres
    assert corps["sort"] == [{"@timestamp": {"order": "asc"}}, {"_id": {"order": "asc"}}]
    # L'alerte brute est le finding tel que lu, avec son identifiant ; l'acteur dit d'où elle vient.
    frais(db)
    brute = db.scalars(select(RawAlert).where(RawAlert.wazuh_id == "f-high")).one()
    assert json.loads(brute.payload)["_source"]["wazuh"]["rule"]["id"] == RULE_B
    assert audits(db, "ticket.create")[0].actor == "wazuh5:indexeur"
    # Second passage : la fenêtre est relue, rien n'est compté deux fois, le curseur a avancé au dernier finding.
    bilan = passer(wapp, world)
    assert bilan["lus"] == 3 and bilan["duplicate"] == 3 and bilan["created"] == 0
    assert len(tickets(db)) == 3 and all(t.occurrences == 1 for t in tickets(db))
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    activation = wz.as_utc(t.wazuh5_curseur)                # aucun finding plus récent que l'activation : il n'a pas bougé
    assert t.wazuh5_reprise is None and t.wazuh5_lu_at is not None and t.wazuh5_erreur is None
    nouveau = dt.datetime.now(dt.timezone.utc)
    nouveau = nouveau.replace(microsecond=nouveau.microsecond // 1000 * 1000)
    indexer.docs.append(finding5(nouveau, "f-nouveau", "high", rule_id="r-nouveau"))
    assert passer(wapp, world)["created"] == 1
    frais(db)
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    assert wz.as_utc(t.wazuh5_curseur) == nouveau > activation
    # Catalogue des règles : identifiant Content Manager d'une règle standard = celui du finding.
    assert db.scalars(select(RegleClient).where(RegleClient.rule_id == RULE_B)).one().cm_id == RULE_B


def test_seuil_d_entree_reglable(wapp, db, world, indexer):
    regler(wapp, db, indexer)
    indexer.docs += [finding5(il_y_a(40), "f-low", "low", rule_id="r-low"), finding5(il_y_a(30), "f-info", "informational", rule_id="r-i")]
    assert passer(wapp, world)["lus"] == 0
    bilan = passer(wapp, world, min_niveau_wazuh5="low")
    assert bilan["created"] == 1 and tickets(db)[0].criticite_initiale == "Faible" and tickets(db)[0].rule_niveau == "low"


def test_finding_en_retard_rattrape_par_la_fenetre(wapp, db, world, indexer):
    """Un finding est écrit après son événement, avec la date de l'événement : il peut dater d'avant le curseur."""
    regler(wapp, db, indexer)
    indexer.docs.append(finding5(il_y_a(5), "f-recent", "high", rule_id=RULE_B))
    assert passer(wapp, world)["created"] == 1
    indexer.docs.append(finding5(il_y_a(300), "f-retard", "critical", rule_id=RULE_C))
    bilan = passer(wapp, world)
    assert bilan["created"] == 1 and bilan["duplicate"] == 1
    # Au-delà de la fenêtre, il n'est plus relu : la fenêtre se règle (KERYX_WAZUH5_FENETRE_S).
    indexer.docs.append(finding5(il_y_a(3000), "f-trop-vieux", "critical", rule_id="r-vieux"))
    assert passer(wapp, world)["created"] == 0
    assert passer(wapp, world, wazuh5_fenetre_s=3600)["created"] == 1


def test_panne_de_l_indexeur_rien_n_est_perdu(wapp, db, world, indexer):
    regler(wapp, db, indexer)
    indexer.docs.append(finding5(il_y_a(20), "f1", "high", rule_id=RULE_B))
    for mode, attendu in (("500", "erreur"), ("junk", "pas celle"), ("403", "refuse le compte"), ("redirect", "redirection")):
        indexer.mode = mode
        bilan = passer(wapp, world)
        assert attendu in bilan["erreur"], mode
        assert passer(wapp, world)["erreur"] == bilan["erreur"]
    frais(db)
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    assert "redirection" in t.wazuh5_erreur and tickets(db) == []
    echecs = audits(db, "wazuh5.lecture_echec")
    assert len(echecs) == 4                      # une ligne par changement d'état, pas une par passage
    assert all(PASSWORD not in json.dumps(e.details) for e in echecs)
    curseur = db.get(Tenant, world["tenants"]["ACME"].id).wazuh5_curseur
    indexer.mode = "ok"
    indexer.docs.append(finding5(dt.datetime.now(dt.timezone.utc), "f2", "critical", rule_id=RULE_C))
    assert passer(wapp, world)["created"] == 2
    assert len(audits(db, "wazuh5.lecture_retablie")) == 1
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    assert t.wazuh5_erreur is None and wz.as_utc(t.wazuh5_curseur) > wz.as_utc(curseur)
    etat = login(wapp, db, "manager").get("/api/v1/politique").json()["items"][0]["wazuh5"]
    assert etat["active"] is True and etat["erreur"] is None and etat["lu_le"]


def test_reprise_apres_un_passage_coupe(wapp, db, world, indexer):
    """Plafond par passage (ou arrêt de Keryx au milieu) : le passage suivant reprend à la position exacte."""
    regler(wapp, db, indexer)
    indexer.docs += [finding5(il_y_a(100 - i), f"f{i:02d}", "high", rule_id=f"regle-{i}") for i in range(7)]
    assert passer(wapp, world, wazuh5_max_par_passage=3)["created"] == 3
    frais(db)
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    assert t.wazuh5_reprise["apres"][1] == "f02"
    avant = len(indexer.requests)
    assert passer(wapp, world, wazuh5_max_par_passage=3)["created"] == 3
    assert json.loads(indexer.requests[avant]["body"])["search_after"][1] == "f02"
    bilan = passer(wapp, world, wazuh5_max_par_passage=3)
    assert bilan["created"] == 1 and bilan["duplicate"] == 0
    assert len(tickets(db)) == 7 and db.get(Tenant, world["tenants"]["ACME"].id).wazuh5_reprise is None


def test_finding_illisible_compte_et_trace_sans_bloquer_les_suivants(wapp, db, world, indexer):
    regler(wapp, db, indexer)
    casse = finding5(il_y_a(30), "f-casse", "high", rule_id=RULE_B)
    del casse["_source"]["wazuh"]["rule"]["id"]
    indexer.docs += [casse, finding5(il_y_a(20), "f-bon", "critical", rule_id=RULE_C)]
    bilan = passer(wapp, world)
    assert bilan["rejetes"] == 1 and bilan["created"] == 1
    rejet = audits(db, "wazuh5.finding_rejete")
    assert len(rejet) == 1 and rejet[0].details["finding"] == "f-casse" and "wazuh.rule.id" in rejet[0].details["motif"]


def test_echec_d_ingestion_reessaye_puis_abandonne_avec_une_trace(wapp, db, world, indexer, monkeypatch):
    regler(wapp, db, indexer)
    indexer.docs += [finding5(il_y_a(30), "f-poison", "high", rule_id=RULE_B), finding5(il_y_a(20), "f-bon", "critical", rule_id=RULE_C)]
    vrai = wazuh_findings.ingest_alert

    def capricieux(db_, settings, tenant, doc, **kw):
        if doc["_id"] == "f-poison":
            raise RuntimeError("panne")
        return vrai(db_, settings, tenant, doc, **kw)
    monkeypatch.setattr(wazuh_findings, "ingest_alert", capricieux)
    for _ in range(2):
        bilan = passer(wapp, world)
        assert "erreur" in bilan and bilan["created"] == 0
    bilan = passer(wapp, world)                 # troisième échec : abandonné, tracé, les suivants passent
    assert bilan["abandonnes"] == 1 and bilan["created"] == 1
    abandon = audits(db, "wazuh5.finding_abandonne")
    assert len(abandon) == 1 and abandon[0].details["finding"] == "f-poison" and abandon[0].details["essais"] == 3


# ---------------------------------------------------------------- cloisonnement
def test_cloisonnement_indexeur_partage_chaque_finding_a_son_client(wapp, db, world, indexer):
    """Un finding lu par la connexion d'un client n'est rattaché qu'à ce client, même si l'indexeur en renvoie
    d'autres [PDIS IV.3.8.g]."""
    regler(wapp, db, indexer, "ACME", "groupe:acme")
    regler(wapp, db, indexer, "DELTA", "groupe:delta")
    indexer.docs += [
        finding5(il_y_a(30), "f-acme", "high", rule_id=RULE_B, groups=("default", "acme")),
        finding5(il_y_a(25), "f-delta", "critical", rule_id=RULE_C, groups=("default", "delta"), name="srv-delta-01", agent="007"),
        finding5(il_y_a(20), "f-deux", "critical", rule_id="r-deux", groups=("acme", "delta"), name="srv-partage", agent="009"),
        finding5(il_y_a(15), "f-autre", "critical", rule_id="r-autre", groups=("default", "globex")),
    ]
    assert passer(wapp, world, "ACME")["created"] == 1
    corps = json.loads(indexer.requests[-1]["body"])
    assert {"bool": {"must_not": [{"terms": {"wazuh.agent.groups": ["delta"]}}]}} in corps["query"]["bool"]["filter"]
    assert passer(wapp, world, "DELTA")["created"] == 1
    assert [(t.ref, t.agent_name) for t in tickets(db)] == [("ACME-1", "srv-essai-01"), ("DELTA-1", "srv-delta-01")]
    # Indexeur défaillant ou malveillant : il renvoie tout. Les findings des autres sont écartés et le fait est tracé.
    indexer.mode = "leak"
    bilan = passer(wapp, world, "ACME")
    assert bilan["hors_source"] == 3 and bilan["created"] == 0 and bilan["duplicate"] == 1
    assert [t.ref for t in tickets(db)] == ["ACME-1", "DELTA-1"]
    trace = audits(db, "wazuh5.findings_hors_source")
    assert len(trace) == 1 and trace[0].details == {"ecartes": 3} and trace[0].tenant_id == world["tenants"]["ACME"].id
    # Ni l'équipe de l'autre client ni le client ne voient ce ticket.
    assert login(wapp, db, "analyst_delta").get("/api/v1/tickets/ACME-1").status_code == 404
    assert login(wapp, db, "client_delta").get("/api/v1/tickets/ACME-1").status_code == 404


def test_cloisonnement_par_cluster(wapp, db, world, indexer):
    regler(wapp, db, indexer, "ACME", "cluster:wazuh-acme")
    adm = regler(wapp, db, indexer, "DELTA", "cluster:wazuh-delta")
    indexer.docs += [finding5(il_y_a(30), "f-a", "high", rule_id=RULE_B, cluster="wazuh-acme"),
                     finding5(il_y_a(20), "f-d", "high", rule_id=RULE_B, cluster="wazuh-delta")]
    assert passer(wapp, world, "ACME")["created"] == 1 and passer(wapp, world, "DELTA")["created"] == 1
    assert [t.ref for t in tickets(db)] == ["ACME-1", "DELTA-1"]
    frais(db)
    assert db.scalars(select(RawAlert).where(RawAlert.wazuh_id == "f-d")).one().tenant_id == world["tenants"]["DELTA"].id
    # Un type de source différent pour deux clients du même indexeur ne les départage pas : refusé.
    r = adm.patch("/api/v1/admin/clients/DELTA", json={"wazuh_indexer_source": "groupe:delta"})
    assert r.status_code == 422


def test_exception_appliquee_par_keryx_sur_un_finding(wapp, db, world, indexer):
    """Une exception appliquée par Keryx (ADR-0040, lot 6) écarte aussi un finding : il est gardé, sans ticket, et
    dédoublonné sur le même identifiant quand la fenêtre est relue."""
    regler(wapp, db, indexer)
    indexer.docs.append(finding5(il_y_a(40), "f1", "high", rule_id=RULE_B))
    assert passer(wapp, world)["created"] == 1                       # la règle entre au catalogue du client
    a, m = login(wapp, db, "analyst_acme"), login(wapp, db, "manager")
    r = a.post("/api/v1/reglages", json={
        "client": "ACME", "rule_id": RULE_B, "type": "exception", "origine": "faux_positifs", "application": "keryx",
        "motif": "Compte de service connu, validé avec le client.", "definition": {"agents": ["pc-essai-02"]}})
    assert r.status_code == 201, r.text
    ref = r.json()["ref"]
    for qui, statut, plus in ((a, "propose", {}), (m, "valide", {}), (a, "deploye", {"fin_jours": 30})):
        s = qui.post(f"/api/v1/reglages/{ref}/statut", json={"statut": statut, **plus})
        assert s.status_code == 200, s.text
    indexer.docs += [finding5(il_y_a(20), "f2", "high", rule_id=RULE_B, name="pc-essai-02", agent="002"),
                     finding5(il_y_a(15), "f3", "high", rule_id=RULE_B, name="srv-autre", agent="003")]
    bilan = passer(wapp, world)
    assert bilan["ecartee"] == 1 and bilan["created"] == 1 and bilan["duplicate"] == 1
    bilan = passer(wapp, world)
    assert bilan["ecartee"] == 1 and bilan["duplicate"] == 2            # relue : toujours écartée, gardée une seule fois
    frais(db)
    e = db.scalars(select(AlerteEcartee)).one()
    assert e.wazuh_id == "f2" and e.agent_name == "pc-essai-02" and e.rule_id == RULE_B
    assert [t.agent_name for t in tickets(db)] == ["srv-essai-01", "srv-autre"]


# ---------------------------------------------------------------- battement de cœur
def test_battement_de_coeur_par_la_lecture_de_l_indexeur(wapp, db, world, indexer):
    """Wazuh 5 n'a plus d'agent 000 : le battement est constaté quand l'indexeur répond et qu'un événement de la
    source du client y a été écrit dans la période [ADR-0032, ADR-0047]."""
    regler(wapp, db, indexer)
    m = login(wapp, db, "manager")
    assert m.put("/api/v1/politique/ACME", json={"battement_active": True, "battement_periode_min": 5}).status_code == 200
    indexer.docs.append(event5(il_y_a(3600), "ev-vieux"))
    indexer.docs.append(event5(il_y_a(30), "ev-autre", groups=("default", "delta")))
    passer(wapp, world)
    frais(db)
    assert db.get(Tenant, world["tenants"]["ACME"].id).battement_at is None
    indexer.docs.append(event5(il_y_a(30), "ev-recent"))
    passer(wapp, world)
    frais(db)
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    assert t.battement_at is not None and t.battement_source.startswith("indexeur:127.0.0.1")
    assert any("/wazuh-events-v5-*/_search" in r["path"] for r in indexer.requests)
    # Indexeur en panne : aucun battement, le délai de la « chaîne muette » court.
    avant = t.battement_at
    indexer.mode = "500"
    passer(wapp, world)
    frais(db)
    assert db.get(Tenant, world["tenants"]["ACME"].id).battement_at == avant


# ---------------------------------------------------------------- importance des équipements
def _agent(db, world, client="ACME", agent_id="001", name="srv-essai-01"):
    db.add(WazuhAgent(tenant_id=world["tenants"][client].id, agent_id=agent_id, name=name, status="active"))
    db.commit()


def test_importance_reglee_sur_la_fiche_de_l_agent(app, db, world):
    """Décision C : l'importance est tenue dans Keryx, par client ; fiche > label Wazuh 4.x > standard."""
    _agent(db, world)
    _agent(db, world, "DELTA", "001", "srv-essai-01")
    creer_compte(app, db, "manager_delta", "manager", [world["tenants"]["DELTA"]])
    url = "/api/v1/parc/ACME/agents/001/importance"
    assert login(app, db, "analyst_acme").put(url, json={"importance": "vital"}).status_code == 403
    assert login(app, db, "client_acme").put(url, json={"importance": "vital"}).status_code == 403
    assert login(app, db, "admin").put(url, json={"importance": "vital"}).status_code == 403
    assert login(app, db, "manager_delta").put(url, json={"importance": "vital"}).status_code == 404
    m = login(app, db, "manager")
    assert m.put(url, json={"importance": "capital"}).status_code == 422
    assert m.put("/api/v1/parc/ACME/agents/999/importance", json={"importance": "vital"}).status_code == 404
    r = m.put(url, json={"importance": "vital"})
    assert r.status_code == 200 and r.json()["importance"] == "vital"
    trace = audits(db, "parc.importance")
    assert len(trace) == 1 and trace[0].details == {"agent": "001", "nom": "srv-essai-01", "avant": None, "importance": "vital"}
    assert trace[0].actor == "manager" and trace[0].tenant_id == world["tenants"]["ACME"].id
    fiche = login(app, db, "analyst_acme").get("/api/v1/parc/ACME/agents/001").json()
    assert fiche["importance"] == "vital" and fiche["importance_source"] == "fiche"
    # Le même nom d'agent chez un autre client n'est pas touché.
    autre = m.get("/api/v1/parc/DELTA/agents/001").json()
    assert autre["importance"] is None and autre["importance_source"] is None
    # Le ticket suivant de cet équipement naît avec l'importance de la fiche, en Wazuh 5 comme en 4.x.
    assert ingest(app, world["keys"]["ACME"], finding5(il_y_a(20), "f1", "high")["_source"]).status_code == 201
    assert ingest(app, world["keys"]["DELTA"], finding5(il_y_a(20), "f1", "high")["_source"]).status_code == 201
    a4 = copy.deepcopy(ALERT_SSH_BRUTEFORCE)
    a4["agent"].update(id="001", name="srv-essai-01")           # label « sensible », fiche « vital » : la fiche prime
    assert ingest(app, world["keys"]["ACME"], a4).status_code == 201
    ts = {t.ref: t.importance for t in tickets(db)}
    assert ts == {"ACME-1": "vital", "DELTA-1": "standard", "ACME-2": "vital"}
    # Fiche vidée : le label Wazuh 4.x est de nouveau lu, puis la valeur par défaut.
    assert m.put(url, json={"importance": None}).status_code == 200
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    frais(db)
    assert importance_equipement(t, "srv-essai-01", "sensible") == ("sensible", "label")
    assert importance_equipement(t, "srv-essai-01", None) == ("standard", "defaut")


# ---------------------------------------------------------------- version de Wazuh du client
def test_version_de_wazuh_choix_du_manager_puis_detection(app, db, world):
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    assert wz.version_wazuh(t) == "4"
    t.wazuh_format_vu = "5"
    assert wz.version_wazuh(t) == "5"
    t.wazuh_manager_version = "v4.14.1"
    assert wz.version_wazuh(t) == "4"                  # la version lue sur le manager prime sur le format reçu
    t.wazuh_manager_version = "5.0.0"
    assert wz.version_wazuh(t) == "5"
    db.rollback()
    m = login(app, db, "manager")
    assert m.put("/api/v1/politique/ACME", json={"wazuh_version_forcee": "6"}).status_code == 422
    assert login(app, db, "analyst_acme").put("/api/v1/politique/ACME", json={"wazuh_version_forcee": "5"}).status_code == 403
    r = m.put("/api/v1/politique/ACME", json={"wazuh_version_forcee": "5"})
    assert r.status_code == 200 and r.json()["wazuh_version_forcee"] == "5" and r.json()["wazuh_version"] == "5"
    trace = audits(db, "client.politique")[-1]
    assert trace.details["wazuh_version_forcee"] == "5" and trace.details["wazuh_version_forcee_avant"] is None
    assert m.put("/api/v1/politique/ACME", json={"wazuh_version_forcee": ""}).json()["wazuh_version"] == "4"
    autres = m.get("/api/v1/politique").json()["items"]
    assert next(c for c in autres if c["key"] == "DELTA")["wazuh_version_forcee"] is None


# ---------------------------------------------------------------- contexte d'un ticket né d'un finding
def test_contexte_d_un_ticket_wazuh5_lit_les_evenements_de_wazuh5(wapp, db, world, indexer):
    regler(wapp, db, indexer)
    indexer.docs.append(finding5(il_y_a(600), "f1", "high", rule_id=RULE_B, event_id="ev-origine"))
    indexer.docs.append(event5(il_y_a(600), "ev-origine"))
    indexer.docs += [event5(il_y_a(600 + 10 * i), f"ev-avant-{i}", log=f"avant {i}") for i in range(1, 4)]
    indexer.docs += [event5(il_y_a(600 - 10 * i), f"ev-apres-{i}", log=f"apres {i}") for i in range(1, 4)]
    indexer.docs.append(event5(il_y_a(595), "ev-autre-client", groups=("default", "delta"), log="SECRET-AUTRE-CLIENT"))
    indexer.docs.append(event5(il_y_a(594), "ev-autre-agent", agent="002", name="pc-essai-02", log="SECRET-AUTRE-AGENT"))
    assert passer(wapp, world)["created"] == 1
    a = login(wapp, db, "analyst_acme")
    avant = len(indexer.requests)
    r = a.post("/api/v1/tickets/ACME-1/wazuh-context", json={"before": 5, "after": 5})
    assert r.status_code == 200, r.text
    assert all(q["path"].startswith("/wazuh-events-v5-*/_search") for q in indexer.requests[avant:])
    corps = json.loads(indexer.requests[avant]["body"])
    assert {"term": {"wazuh.agent.id": "001"}} in corps["query"]["bool"]["filter"]
    assert {"term": {"wazuh.agent.groups": "acme"}} in corps["query"]["bool"]["filter"]
    texte = r.text
    assert "avant 1" in texte and "apres 3" in texte and "SECRET" not in texte
    ctx = r.json()["document"]
    assert ctx["alert"]["id"] == "f1" and ctx["source"]["index_pattern"] == "wazuh-events-v5-*"
    assert ctx["alert_entry"]["rule_id"] == RULE_B and ctx["alert_entry"]["rule_level"] == "high"
    assert ctx["alert_entry"]["data"]["source.ip"] == "198.51.100.23"
    assert len(ctx["before"]) == 3 and len(ctx["after"]) == 3
    assert all(e["id"] != "ev-origine" for e in ctx["before"] + ctx["after"])     # l'événement d'origine est affiché à part
    indexer.mode = "leak"
    fuite = a.post("/api/v1/tickets/ACME-1/wazuh-context", json={"before": 5, "after": 5})
    assert "SECRET" not in fuite.text
