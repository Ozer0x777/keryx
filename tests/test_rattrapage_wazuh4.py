"""Rattrapage des alertes de Wazuh 4.x dans l'indexeur du client. [ADR-0049]

[PDIS IV.2.1.w contenu du ticket ; IV.2.1.aa contexte rattaché ; IV.3.8.g cloisonnement ; IV.3.9.c journalisation]
L'indexeur est le faux indexeur local (tests/fake_indexer.py) : ces tests vérifient ce que Keryx demande et ce qu'il
fait des réponses, pas la tenue d'un vrai indexeur Wazuh 4 (voir l'ADR-0049, « Essais »).
"""
import datetime as dt
import json

import pytest
from sqlalchemy import select

from keryx import alerte_wazuh, wazuh_rattrapage
from keryx.api import create_app
from keryx.ids import utcnow
from keryx.ingest import deja_connues
from keryx.models import AlerteEcartee, AuditEntry, RawAlert, Tenant, Ticket, TicketEvent

from .conftest import ingest, login
from .fake_indexer import PASSWORD, USER, FakeIndexer, alerte4, envoi4, finding5, iso5, wazuh_time


def il_y_a(secondes: float) -> dt.datetime:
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


def regler(app, db, fake, client="ACME", source=None):
    """L'Admin règle l'indexeur du client : rien d'autre n'est demandé pour que le rattrapage commence."""
    adm = getattr(app.state, "adm_essai", None) or login(app, db, "admin")
    app.state.adm_essai = adm           # une seule connexion par essai : un code TOTP ne sert qu'une fois
    r = adm.patch(f"/api/v1/admin/clients/{client}", json={
        "wazuh_indexer_url": fake.url, "wazuh_indexer_user": USER, "wazuh_indexer_password": PASSWORD,
        "wazuh_ca_pem": fake.ca_pem, "wazuh_indexer_source": source})
    assert r.status_code == 200, r.text
    return adm


def passer(app, world, client="ACME", **reglages):
    s = app.state.settings
    for k, v in reglages.items():
        setattr(s, k, v)
    return wazuh_rattrapage.relever_client(app.state.SessionLocal, s, app.state.box, world["tenants"][client].id)


def frais(db):
    db.rollback()
    db.expire_all()


def commencer(app, db, world, fake, client="ACME", source=None, recul_s=3600):
    """Indexeur réglé, premier passage fait (il pose le début du rattrapage), puis début reculé d'une heure : les
    alertes datées de quelques minutes sont dans la période relue, comme après une heure de service."""
    adm = regler(app, db, fake, client, source)
    assert passer(app, world, client)["lus"] == 0
    frais(db)
    t = db.get(Tenant, world["tenants"][client].id)
    assert t.rattrapage_depuis is not None and t.rattrapage_curseur is not None
    t.rattrapage_depuis = t.rattrapage_curseur = utcnow() - dt.timedelta(seconds=recul_s)
    db.commit()
    fake.requests.clear()
    return adm


def tickets(db, client=None):
    frais(db)
    return [t for t in db.scalars(select(Ticket).order_by(Ticket.seq)) if client is None or t.ref.startswith(client + "-")]


def audits(db, action):
    frais(db)
    return db.scalars(select(AuditEntry).where(AuditEntry.action == action).order_by(AuditEntry.seq)).all()


def vue_admin(adm, client="ACME"):
    return next(c for c in adm.get("/api/v1/admin/clients").json()["items"] if c["key"] == client)["rattrapage"]


# ---------------------------------------------------------------- clé de dédoublonnage
def test_la_cle_d_une_alerte_est_son_identifiant_et_son_manager():
    """Le champ id n'est unique que chez un manager : l'origine (manager, cluster, nœud) le complète. L'envoi et le
    document de l'indexeur donnent la même clé ; le _id du document n'y entre pas."""
    doc = alerte4(il_y_a(600), "1703012345.123456", doc_id="Xb3-indexeur", manager="mgr-a")
    a_index, a_envoi = alerte_wazuh.lire(doc["_source"]), alerte_wazuh.lire(envoi4(doc))
    assert (a_index.wazuh_id, a_index.origine) == (a_envoi.wazuh_id, a_envoi.origine) == \
        ("1703012345.123456", "manager=mgr-a;cluster=;noeud=")
    assert alerte_wazuh.cle_4(doc["_source"]) == (a_index.wazuh_id, a_index.origine)
    autre = alerte_wazuh.lire(alerte4(il_y_a(600), "1703012345.123456", manager="mgr-b")["_source"])
    assert autre.wazuh_id == a_index.wazuh_id and autre.origine != a_index.origine
    grappe = alerte_wazuh.lire(alerte4(il_y_a(600), "1.2", manager="mgr-a", cluster="prod", node="worker-2")["_source"])
    assert grappe.origine == "manager=mgr-a;cluster=prod;noeud=worker-2"
    sans = alerte_wazuh.lire({"id": "1.2", "rule": {"id": "5712", "level": 10}})
    assert sans.origine is None and alerte_wazuh.cle_4("pas un objet") == (None, None)
    assert alerte_wazuh.lire(finding5(il_y_a(60), "f1")).origine is None        # Wazuh 5 : identifiant unique dans l'indexeur


def test_deux_managers_d_un_meme_client_avec_le_meme_identifiant(wapp, db, world, indexer):
    """Deux managers d'un client écrivent le même id : ce sont deux alertes, par l'envoi comme par le rattrapage."""
    commencer(wapp, db, world, indexer)
    a = alerte4(il_y_a(900), "1703012345.123456", manager="mgr-a", rule_id="5712", name="srv-a", agent="001")
    b = alerte4(il_y_a(890), "1703012345.123456", manager="mgr-b", rule_id="5503", name="srv-b", agent="001")
    c = alerte4(il_y_a(880), "1703012399.5", manager="mgr-a", rule_id="5716", name="srv-c", agent="002")
    d = alerte4(il_y_a(870), "1703012399.5", manager="mgr-b", rule_id="5720", name="srv-d", agent="002")
    # Par l'envoi : avant la 0.21.0, la seconde était prise pour un renvoi de la première.
    assert ingest(wapp, world["keys"]["ACME"], envoi4(a)).json()["status"] == "created"
    assert ingest(wapp, world["keys"]["ACME"], envoi4(b)).json()["status"] == "created"
    assert ingest(wapp, world["keys"]["ACME"], envoi4(a)).json()["status"] == "duplicate"
    # Par le rattrapage : a et b sont déjà là, c et d sont deux alertes distinctes.
    indexer.docs += [a, b, c, d]
    bilan = passer(wapp, world)
    assert (bilan["lus"], bilan["duplicate"], bilan["created"], bilan["rattrapees"]) == (4, 2, 2, 2)
    assert [t.rule_id for t in tickets(db)] == ["5712", "5503", "5716", "5720"]
    assert passer(wapp, world)["rattrapees"] == 0 and len(tickets(db)) == 4
    frais(db)
    assert {(r.wazuh_id, r.origine) for r in db.scalars(select(RawAlert))} == {
        ("1703012345.123456", "manager=mgr-a;cluster=;noeud="), ("1703012345.123456", "manager=mgr-b;cluster=;noeud="),
        ("1703012399.5", "manager=mgr-a;cluster=;noeud="), ("1703012399.5", "manager=mgr-b;cluster=;noeud=")}


def test_alerte_recue_avant_la_mise_a_jour_reconnue_sur_son_identifiant(wapp, db, world, indexer):
    """Une ligne sans origine (reçue avant la 0.21.0) se compare sur l'identifiant seul : jamais de doublon à la
    mise à jour, quel que soit le manager."""
    commencer(wapp, db, world, indexer)
    doc = alerte4(il_y_a(600), "1703000000.1", manager="mgr-a")
    assert ingest(wapp, world["keys"]["ACME"], envoi4(doc)).status_code == 201
    frais(db)
    for r in db.scalars(select(RawAlert)):
        r.origine = None
    db.commit()
    indexer.docs += [doc, alerte4(il_y_a(590), "1703000000.1", manager="mgr-b", rule_id="5503")]
    bilan = passer(wapp, world)
    assert bilan["duplicate"] == 2 and bilan["rattrapees"] == 0 and len(tickets(db)) == 1
    assert ingest(wapp, world["keys"]["ACME"], envoi4(doc)).json()["status"] == "duplicate"


# ---------------------------------------------------------------- rattrapage, sans doublon
def test_alerte_jamais_envoyee_rattrapee_et_marquee(wapp, db, world, indexer):
    adm = commencer(wapp, db, world, indexer)
    doc = alerte4(il_y_a(600), "1703012345.111", doc_id="AZ-indexeur-1")
    indexer.docs.append(doc)
    bilan = passer(wapp, world)
    assert bilan["created"] == 1 and bilan["rattrapees"] == 1 and "erreur" not in bilan
    t = tickets(db)[0]
    assert t.ref == "ACME-1" and t.rule_id == "5712" and t.format_alerte == "4" and t.criticite_initiale == "Moyenne"
    assert t.agent_name == "srv-web-01" and t.collecteur == "wazuh-manager-01"
    # Marquée : acteur dédié sur le ticket et au journal, compteur du client, trace du passage.
    frais(db)
    assert db.scalars(select(TicketEvent).where(TicketEvent.ticket_id == t.id, TicketEvent.action == "creation")).one().actor \
        == "wazuh4:rattrapage"
    assert audits(db, "ticket.create")[-1].actor == "wazuh4:rattrapage"
    trace = audits(db, "rattrapage.alertes")
    assert len(trace) == 1 and trace[0].details == {"rattrapees": 1, "tickets": 1, "occurrences": 0, "ecartees": 0}
    brute = db.scalars(select(RawAlert)).one()
    assert brute.wazuh_id == "1703012345.111" and json.loads(brute.payload)["id"] == "1703012345.111"
    assert "_id" not in json.loads(brute.payload)             # l'alerte du manager, pas l'enveloppe de la recherche
    etat = vue_admin(adm)
    assert etat["active"] and etat["concerne"] and etat["rattrapees_24h"] == 1 and etat["rattrapees_total"] == 1
    assert etat["lu_le"] and etat["erreur"] is None and PASSWORD not in json.dumps(etat)
    # La requête : alertes 4.x du client, seuil de l'ingestion, bornée par le délai de grâce, triée pour la reprise.
    body = indexer.searches()[0]
    filtres = body["query"]["bool"]["filter"]
    assert indexer.requests[0]["path"].startswith("/wazuh-alerts-*/_search")
    assert {"range": {"rule.level": {"gte": 7}}} in filtres and "lt" in filtres[0]["range"]["@timestamp"]
    assert body["sort"] == [{"@timestamp": {"order": "asc"}}, {"_id": {"order": "asc"}}]
    # Un second passage ne recompte rien, et sans alerte rattrapée il n'écrit pas au journal.
    bilan = passer(wapp, world)
    assert bilan["duplicate"] == 1 and bilan["rattrapees"] == 0
    assert len(audits(db, "rattrapage.alertes")) == 1 and len(tickets(db)) == 1
    # État du système et Politique : le même état, sans secret.
    systeme = adm.get("/api/v1/admin/system").json()["rattrapage_w4"]
    assert [(c["client"], c["rattrapees_24h"]) for c in systeme["clients"]] == [("ACME", 1)] and systeme["delai_s"] == 300
    pol = next(c for c in login(wapp, db, "manager").get("/api/v1/politique").json()["items"] if c["key"] == "ACME")
    assert pol["rattrapage"]["rattrapees_24h"] == 1


def test_aucun_doublon_envoi_puis_relecture(wapp, db, world, indexer):
    commencer(wapp, db, world, indexer)
    doc = alerte4(il_y_a(600), "1703012345.222")
    assert ingest(wapp, world["keys"]["ACME"], envoi4(doc)).json() == {"status": "created", "ticket": "ACME-1", "occurrences": 1}
    indexer.docs.append(doc)
    bilan = passer(wapp, world)
    assert bilan["lus"] == 1 and bilan["duplicate"] == 1 and bilan["rattrapees"] == 0
    t, = tickets(db)
    assert t.occurrences == 1 and audits(db, "rattrapage.alertes") == []
    frais(db)
    assert db.get(Tenant, world["tenants"]["ACME"].id).rattrapage_total == 0
    assert len(db.scalars(select(RawAlert)).all()) == 1


def test_aucun_doublon_relecture_puis_envoi(wapp, db, world, indexer):
    """L'envoi arrive après le rattrapage (file sur disque du script vidée au retour de Keryx) : doublon ordinaire."""
    commencer(wapp, db, world, indexer)
    doc = alerte4(il_y_a(600), "1703012345.333")
    indexer.docs.append(doc)
    assert passer(wapp, world)["rattrapees"] == 1
    r = ingest(wapp, world["keys"]["ACME"], envoi4(doc))
    assert r.status_code == 200 and r.json() == {"status": "duplicate", "ticket": "ACME-1", "occurrences": 1}
    t, = tickets(db)
    assert t.occurrences == 1
    frais(db)
    assert len(db.scalars(select(RawAlert)).all()) == 1


def test_alerte_ecartee_par_un_reglage_connue_aussi(wapp, db, world, indexer, alert):
    """Une alerte écartée par une exception de Keryx (ADR-0040) n'a pas de ticket mais elle est gardée : relue, elle
    n'est pas écartée une seconde fois. Une alerte jamais envoyée que l'exception vise est écartée par le rattrapage
    comme elle l'aurait été par l'envoi."""
    from .test_reglages import _alerte, _tickets
    from .test_reglages_keryx import _keryx
    commencer(wapp, db, world, indexer)
    _tickets(wapp, world, alert, n=1)                                        # la règle est au catalogue du client
    _keryx(login(wapp, db, "analyst_acme"), login(wapp, db, "manager"))      # exception sur l'agent srv-002

    def indexee(n, secondes):
        a = _alerte(alert, n, agent="002")
        a["timestamp"], a["@timestamp"] = wazuh_time(il_y_a(secondes)), iso5(il_y_a(secondes))
        return {"_index": "wazuh-alerts-4.x-2026.12.24", "_id": f"doc-{n}", "_source": a}

    envoyee, jamais = indexee(10, 600), indexee(11, 590)
    assert ingest(wapp, world["keys"]["ACME"], envoi4(envoyee)).json() == {"status": "ecartee", "reglage": "ACME-R1"}
    indexer.docs += [envoyee, jamais]
    bilan = passer(wapp, world)
    assert bilan["lus"] == 2 and bilan["duplicate"] == 1 and bilan["ecartee"] == 1 and bilan["rattrapees"] == 1
    assert passer(wapp, world)["duplicate"] == 2
    frais(db)
    ecartees = db.scalars(select(AlerteEcartee).order_by(AlerteEcartee.wazuh_id)).all()
    assert [(e.wazuh_id, e.origine) for e in ecartees] == [("1732113662.10", "manager=wazuh-manager-01;cluster=;noeud="),
                                                           ("1732113662.11", "manager=wazuh-manager-01;cluster=;noeud=")]
    assert len(tickets(db)) == 1
    assert audits(db, "reglage.alerte_ecartee")[-1].actor == "wazuh4:rattrapage"
    assert audits(db, "rattrapage.alertes")[-1].details == {"rattrapees": 1, "tickets": 0, "occurrences": 0, "ecartees": 1}


def test_cle_des_alertes_deja_connues(wapp, db, world):
    tid = world["tenants"]["ACME"].id
    a = alerte4(il_y_a(600), "1703012345.444", manager="mgr-a")
    b = alerte4(il_y_a(600), "1703012345.444", manager="mgr-b")
    cle_a, cle_b = alerte_wazuh.cle_4(a["_source"]), alerte_wazuh.cle_4(b["_source"])
    assert deja_connues(db, tid, [cle_a]) == set() and deja_connues(db, tid, []) == set()
    assert ingest(wapp, world["keys"]["ACME"], envoi4(b)).status_code == 201
    frais(db)
    assert deja_connues(db, tid, [cle_a, cle_b, (None, None), ("inconnu", None)]) == {cle_b}
    assert deja_connues(db, tid, [("1703012345.444", None)]) == {("1703012345.444", None)}    # sans origine : identifiant seul
    assert deja_connues(db, world["tenants"]["DELTA"].id, [cle_b]) == set()                   # jamais d'un client à l'autre


def test_alerte_sous_le_seuil_ou_battement_jamais_rattrapes(wapp, db, world, indexer):
    commencer(wapp, db, world, indexer)
    indexer.docs += [alerte4(il_y_a(600), "1703012345.1", level=5),
                     alerte4(il_y_a(590), "1703012345.2", level=12, groups=("keryx_battement",), agent="000")]
    bilan = passer(wapp, world)
    # Sous le seuil : jamais demandée à l'indexeur. Battement : lu, jamais noté (relu en retard, il ne prouve rien).
    assert bilan["lus"] == 1 and bilan["battement"] == 1 and bilan["rattrapees"] == 0 and tickets(db) == []
    frais(db)
    assert db.get(Tenant, world["tenants"]["ACME"].id).battement_at is None


def test_alerte_sans_identifiant_refusee_avec_une_trace(wapp, db, world, indexer):
    commencer(wapp, db, world, indexer)
    doc = alerte4(il_y_a(600), "x", doc_id="doc-sans-id")
    del doc["_source"]["id"]
    indexer.docs += [doc, alerte4(il_y_a(590), "1703012345.9", rule_id="5503")]
    bilan = passer(wapp, world)
    assert bilan["rejetes"] == 1 and bilan["created"] == 1
    rejet = audits(db, "rattrapage.alerte_rejetee")
    assert len(rejet) == 1 and rejet[0].details["alerte"] == "doc-sans-id" and "identifiant" in rejet[0].details["motif"]


# ---------------------------------------------------------------- délai de grâce, début, reprise
def test_delai_de_grace(wapp, db, world, indexer):
    """Seules les alertes plus vieilles que le délai sont relues : l'envoi normal arrive d'abord."""
    commencer(wapp, db, world, indexer)
    vieille, recente = alerte4(il_y_a(400), "1703012345.10"), alerte4(il_y_a(20), "1703012345.11", rule_id="5503")
    indexer.docs += [vieille, recente]
    bilan = passer(wapp, world, rattrapage_delai_s=300)
    assert bilan["lus"] == 1 and bilan["created"] == 1 and [t.rule_id for t in tickets(db)] == ["5712"]
    # L'envoi apporte la récente pendant son délai de grâce : quand le rattrapage la relit, c'est un doublon.
    assert ingest(wapp, world["keys"]["ACME"], envoi4(recente)).status_code == 201
    bilan = passer(wapp, world, rattrapage_delai_s=1)
    assert bilan["duplicate"] == 2 and bilan["rattrapees"] == 0 and len(tickets(db)) == 2
    frais(db)
    assert db.get(Tenant, world["tenants"]["ACME"].id).rattrapage_total == 1


def test_rien_d_anterieur_au_debut_n_est_relu(wapp, db, world, indexer):
    """Actif par défaut dès que l'indexeur est réglé ; le premier passage pose le début : l'historique de l'indexeur
    ne devient pas des tickets à la mise à jour."""
    indexer.docs.append(alerte4(il_y_a(3600), "1703000000.1"))
    indexer.docs.append(alerte4(il_y_a(600), "1703000000.2", rule_id="5503"))
    adm = regler(wapp, db, indexer)
    etat = vue_admin(adm)
    assert etat["active"] and etat["concerne"] and etat["depuis"] is None and etat["lu_le"] is None
    for _ in range(2):
        bilan = passer(wapp, world, rattrapage_delai_s=1)
        assert bilan["lus"] == 0 and "erreur" not in bilan
    assert tickets(db) == []
    debut = audits(db, "rattrapage.debut")
    assert len(debut) == 1 and debut[0].actor == "keryx" and debut[0].details["depuis"] == vue_admin(adm)["depuis"]
    # Une alerte écrite après le début est rattrapée.
    import time
    indexer.docs.append(alerte4(il_y_a(0), "1703000000.3", rule_id="5716"))
    time.sleep(1.2)
    assert passer(wapp, world, rattrapage_delai_s=1)["created"] == 1
    assert [t.rule_id for t in tickets(db)] == ["5716"]


def test_sans_indexeur_regle_rien_n_est_fait(wapp, db, world, indexer):
    adm = login(wapp, db, "admin")
    etat = vue_admin(adm)
    assert etat["active"] is True and etat["concerne"] is False and etat["erreur"] is None
    assert passer(wapp, world) == {} and indexer.requests == []
    assert wazuh_rattrapage.relever_tous(wapp.state.SessionLocal, wapp.state.settings, wapp.state.box) == 0
    assert adm.get("/api/v1/admin/system").json()["rattrapage_w4"]["clients"] == []


def test_panne_de_l_indexeur_puis_reprise_sans_perte(wapp, db, world, indexer):
    adm = commencer(wapp, db, world, indexer)
    indexer.docs += [alerte4(il_y_a(900 - i), f"1703012345.{i}", rule_id=str(5700 + i)) for i in range(5)]
    indexer.mode = "500"
    for _ in range(2):
        bilan = passer(wapp, world)
        assert "erreur" in bilan and bilan["lus"] == 0
    echec = audits(db, "rattrapage.lecture_echec")
    assert len(echec) == 1 and echec[0].details == {"erreur": "statut_500"}      # un changement d'état, pas une ligne par passage
    assert "DETAIL-INTERNE" not in vue_admin(adm)["erreur"] and "500" in vue_admin(adm)["erreur"]
    indexer.mode = "ok"
    # Reprise par passages plafonnés : position exacte gardée, rien de perdu, rien en double.
    bilan = passer(wapp, world, rattrapage_max_par_passage=2)
    assert bilan["lus"] == 2 and bilan["created"] == 2 and vue_admin(adm)["en_reprise"] is True
    assert len(audits(db, "rattrapage.lecture_retablie")) == 1 and vue_admin(adm)["erreur"] is None
    bilan = passer(wapp, world, rattrapage_max_par_passage=100)
    assert bilan["lus"] == 3 and bilan["created"] == 3 and vue_admin(adm)["en_reprise"] is False
    assert [t.rule_id for t in tickets(db)] == ["5700", "5701", "5702", "5703", "5704"]
    assert passer(wapp, world)["rattrapees"] == 0 and vue_admin(adm)["rattrapees_24h"] == 5


def test_reprise_exacte_quand_la_page_finit_par_des_alertes_deja_recues(wapp, db, world, indexer, monkeypatch):
    """Les alertes déjà reçues sont sautées sans transaction par alerte : la position de reprise est tout de même
    gardée en fin de page."""
    from keryx import lecture_indexeur
    monkeypatch.setattr(lecture_indexeur, "PAGES", (2, 1))
    commencer(wapp, db, world, indexer)
    docs = [alerte4(il_y_a(900 - i), f"1703012345.{i}", rule_id=str(5700 + i)) for i in range(5)]
    for d in docs[:2]:
        assert ingest(wapp, world["keys"]["ACME"], envoi4(d)).status_code == 201
    indexer.docs += docs
    bilan = passer(wapp, world, rattrapage_max_par_passage=2)
    assert bilan["lus"] == 2 and bilan["duplicate"] == 2 and bilan["rattrapees"] == 0
    frais(db)
    reprise = db.get(Tenant, world["tenants"]["ACME"].id).rattrapage_reprise
    assert reprise["apres"][1] == docs[1]["_id"]
    indexer.requests.clear()
    bilan = passer(wapp, world, rattrapage_max_par_passage=100)
    assert bilan["lus"] == 3 and bilan["created"] == 3
    assert indexer.searches()[0]["search_after"] == reprise["apres"]


# ---------------------------------------------------------------- cloisonnement [PDIS IV.3.8.g]
def test_indexeur_partage_sans_source_refuse(wapp, db, world, indexer):
    """Deux clients peuvent lire les mêmes index : rien n'est relu tant que chacun n'a pas sa source."""
    adm = regler(wapp, db, indexer, "ACME")
    indexer.docs.append(alerte4(il_y_a(600), "1703012345.1"))
    assert passer(wapp, world, "ACME")["lus"] == 0                    # seul à lire ces index : aucune source exigée
    # Un second client sur les mêmes index : l'API refuse de l'enregistrer sans source, et tant que le premier n'a pas
    # la sienne, aucun des deux n'est relu.
    r = adm.patch("/api/v1/admin/clients/DELTA", json={
        "wazuh_indexer_url": indexer.url, "wazuh_indexer_user": USER, "wazuh_indexer_password": PASSWORD,
        "wazuh_ca_pem": indexer.ca_pem})
    assert r.status_code == 422 and "source" in r.json()["detail"]
    regler(wapp, db, indexer, "DELTA", "manager:mgr-delta")
    indexer.requests.clear()
    for client in ("ACME", "DELTA"):
        bilan = passer(wapp, world, client)
        assert "source" in bilan["erreur"] and "lus" not in bilan
    assert indexer.requests == [] and tickets(db) == []
    assert [e.details for e in audits(db, "rattrapage.lecture_echec")] == [{"erreur": "source_manquante"}] * 2
    assert "source" in vue_admin(adm)["erreur"]
    assert wazuh_rattrapage.relever_tous(wapp.state.SessionLocal, wapp.state.settings, wapp.state.box) == 0
    # Chacun sa source, du même type : la lecture reprend, bornée.
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_indexer_source": "manager:mgr-acme"}).status_code == 200
    assert passer(wapp, world, "ACME")["lus"] == 0 and passer(wapp, world, "DELTA")["lus"] == 0
    assert len(audits(db, "rattrapage.lecture_retablie")) == 2 and vue_admin(adm)["erreur"] is None
    assert all({"term": {"manager.name": "mgr-acme"}} in s["query"]["bool"]["filter"]
               or {"term": {"manager.name": "mgr-delta"}} in s["query"]["bool"]["filter"] for s in indexer.searches())


def test_source_qui_ne_borne_rien_en_wazuh4_refusee(wapp, db, world, indexer):
    """Une source de type groupe d'agents (Wazuh 5) ne borne pas des alertes 4.x, qui ne portent pas les groupes."""
    adm = regler(wapp, db, indexer, "ACME", "groupe:acme")
    bilan = passer(wapp, world)
    assert "groupe" in bilan["erreur"] and indexer.requests == []
    assert audits(db, "rattrapage.lecture_echec")[0].details == {"erreur": "reglage_refuse"}
    assert "groupe" in vue_admin(adm)["erreur"]


def test_document_d_un_autre_client_ecarte(wapp, db, world, indexer):
    """La requête est bornée par la source du client et chaque document reçu est revérifié : l'alerte d'un autre
    client, même renvoyée par un indexeur défaillant, n'est rattachée à personne d'autre que lui."""
    regler(wapp, db, indexer, "DELTA", "manager:mgr-delta")
    commencer(wapp, db, world, indexer, "ACME", "manager:mgr-acme")
    commencer(wapp, db, world, indexer, "DELTA", "manager:mgr-delta")
    indexer.docs += [alerte4(il_y_a(600), "1703012345.1", manager="mgr-acme", name="srv-acme"),
                     alerte4(il_y_a(590), "1703012345.1", manager="mgr-delta", name="SECRET-DELTA", rule_id="5503"),
                     alerte4(il_y_a(580), "1703012345.7", manager="mgr-inconnu", name="SECRET-TIERS", rule_id="5716")]
    bilan = passer(wapp, world, "ACME")
    assert bilan["lus"] == 1 and bilan["created"] == 1 and bilan["hors_source"] == 0
    assert {"term": {"manager.name": "mgr-acme"}} in indexer.searches()[0]["query"]["bool"]["filter"]
    # Indexeur défaillant : il ignore la borne et renvoie tout. Keryx écarte, compte et trace.
    indexer.mode = "leak"
    bilan = passer(wapp, world, "ACME")
    assert bilan["lus"] == 3 and bilan["hors_source"] == 2 and bilan["duplicate"] == 1 and bilan["rattrapees"] == 0
    assert [e.details for e in audits(db, "rattrapage.alertes_hors_source")] == [{"ecartes": 2}]
    acme = tickets(db, "ACME")
    assert len(acme) == 1 and acme[0].agent_name == "srv-acme" and tickets(db, "DELTA") == []
    frais(db)
    assert all("SECRET" not in r.payload for r in db.scalars(select(RawAlert)))
    bilan = passer(wapp, world, "DELTA")
    assert bilan["hors_source"] == 2 and bilan["created"] == 1
    delta, = tickets(db, "DELTA")
    assert delta.agent_name == "SECRET-DELTA" and delta.tenant_id == world["tenants"]["DELTA"].id
    # Même identifiant d'alerte chez les deux clients : chacun a la sienne, la clé est propre au client.
    frais(db)
    assert sorted((r.tenant_id == world["tenants"]["ACME"].id, r.wazuh_id) for r in db.scalars(select(RawAlert))) == \
        [(False, "1703012345.1"), (True, "1703012345.1")]


def test_source_de_type_cluster(wapp, db, world, indexer):
    commencer(wapp, db, world, indexer, source="cluster:prod-acme")
    indexer.docs += [alerte4(il_y_a(600), "1.1", manager="node-a", cluster="prod-acme", node="master"),
                     alerte4(il_y_a(590), "1.1", manager="node-b", cluster="prod-acme", node="worker-1", rule_id="5503"),
                     alerte4(il_y_a(580), "1.2", manager="node-a", cluster="autre", node="master", rule_id="5716")]
    bilan = passer(wapp, world)
    assert bilan["lus"] == 2 and bilan["created"] == 2 and bilan["hors_source"] == 0
    assert {"term": {"cluster.name": "prod-acme"}} in indexer.searches()[0]["query"]["bool"]["filter"]


# ---------------------------------------------------------------- coupure par l'Admin, Wazuh 5
def test_coupure_par_l_admin_tracee_puis_reprise(wapp, db, world, indexer):
    adm = commencer(wapp, db, world, indexer)
    for qui in ("manager", "analyst_acme", "client_acme"):
        assert login(wapp, db, qui).patch("/api/v1/admin/clients/ACME", json={"rattrapage_wazuh4": False}).status_code == 403
    r = adm.patch("/api/v1/admin/clients/ACME", json={"rattrapage_wazuh4": False})
    assert r.status_code == 200 and r.json()["rattrapage"]["active"] is False and r.json()["rattrapage"]["concerne"] is True
    coupure = audits(db, "rattrapage.coupure")
    assert len(coupure) == 1 and coupure[0].actor == "admin" and coupure[0].object_id == "ACME"
    assert audits(db, "client.update")[-1].details["rattrapage_wazuh4"] is False
    indexer.docs.append(alerte4(il_y_a(600), "1703012345.1"))
    assert passer(wapp, world) == {} and indexer.requests == []
    assert wazuh_rattrapage.relever_tous(wapp.state.SessionLocal, wapp.state.settings, wapp.state.box) == 0
    systeme = adm.get("/api/v1/admin/system").json()["rattrapage_w4"]["clients"]
    assert [(c["client"], c["active"]) for c in systeme] == [("ACME", False)]
    # Le même réglage renvoyé ne trace rien de plus.
    assert adm.patch("/api/v1/admin/clients/ACME", json={"rattrapage_wazuh4": False}).status_code == 200
    assert len(audits(db, "rattrapage.coupure")) == 1
    # Reprise : le rattrapage repart de maintenant, ce qui a été écrit pendant la coupure n'est pas relu.
    assert adm.patch("/api/v1/admin/clients/ACME", json={"rattrapage_wazuh4": True}).json()["rattrapage"]["active"] is True
    assert len(audits(db, "rattrapage.reprise")) == 1
    assert passer(wapp, world, rattrapage_delai_s=1)["lus"] == 0 and tickets(db) == []
    assert len(audits(db, "rattrapage.debut")) == 2
    assert wazuh_rattrapage.relever_tous(wapp.state.SessionLocal, wapp.state.settings, wapp.state.box) == 1


def test_client_en_wazuh5_non_concerne(wapp, db, world, indexer):
    """Un client en Wazuh 5 reçoit ses alertes par la lecture des findings (ADR-0047) : le rattrapage ne lit rien."""
    adm = commencer(wapp, db, world, indexer)
    indexer.docs.append(alerte4(il_y_a(600), "1703012345.1"))
    frais(db)
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    t.wazuh_version_forcee = "5"
    db.commit()
    assert passer(wapp, world) == {} and indexer.requests == []
    assert wazuh_rattrapage.relever_tous(wapp.state.SessionLocal, wapp.state.settings, wapp.state.box) == 0
    etat = vue_admin(adm)
    assert etat["concerne"] is False and etat["wazuh5"] is True
    assert adm.get("/api/v1/admin/system").json()["rattrapage_w4"]["clients"] == []
    # Retour en Wazuh 4 (bascule annulée, ou version forcée le temps de la bascule) : la lecture reprend à son
    # curseur, rien de ce qui a été écrit entre-temps n'est perdu.
    frais(db)
    db.get(Tenant, world["tenants"]["ACME"].id).wazuh_version_forcee = "4"
    db.commit()
    assert passer(wapp, world)["created"] == 1


def test_compteur_par_heure_oublie_au_dela_d_un_jour(db, world):
    t = world["tenants"]["ACME"]
    maintenant = utcnow()
    wazuh_rattrapage.compter(t, 3, maintenant - dt.timedelta(hours=30))
    wazuh_rattrapage.compter(t, 2, maintenant - dt.timedelta(hours=5))
    wazuh_rattrapage.compter(t, 1, maintenant)
    assert wazuh_rattrapage.rattrapees_24h(t, maintenant) == 3 and t.rattrapage_total == 6
    assert len(t.rattrapage_compteurs) == 2                 # l'heure d'il y a trente heures est oubliée
    db.commit()
    frais(db)
    assert wazuh_rattrapage.etat(db.get(Tenant, t.id))["rattrapees_24h"] == 3


def test_tache_de_fond_du_registre(wapp, db, world, indexer):
    from keryx import taches
    commencer(wapp, db, world, indexer)
    indexer.docs.append(alerte4(il_y_a(600), "1703012345.1"))
    reg = {t.nom: t for t in wapp.state.taches.taches.values()}
    assert "rattrapage-wazuh4" in reg and reg["rattrapage-wazuh4"].variable == "KERYX_RATTRAPAGE_W4_POLL_S"
    reg["rattrapage-wazuh4"].fonction(taches.Passage(__import__("threading").Event()))
    assert len(tickets(db)) == 1
