"""Tâches de fond et worker (ADR-0043) : registre, bail par tâche (une seule exécution à la fois, entre fils comme
entre processus), bail expiré repris, arrêt propre, mode console sans tâche dans l'API, commande `keryx worker`,
actions confiées au worker, état des tâches dans « État du système ».
[PDIS IV.3.8.d, IV.5.1.e ; OWASP ASVS 5.0.0 15.4.1, 15.4.2, 15.4.3, 16.3.4]"""
import dataclasses
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from keryx import cli, notify, routes_portails, synchro, taches
from keryx.api import create_app
from keryx.config import Settings, mode_taches, sans_taches_de_fond
from keryx.ids import as_utc, utcnow
from keryx.models import AuditEntry, Notification, Portail, TacheDemande, TacheFond

from .conftest import ALERT_SSH_BRUTEFORCE, SECRET_KEY, ingest, login
from .test_astreinte import FakeWebhook, _canal
from .test_notifications import FakeSMTP, _contacts

RACINE = Path(__file__).parents[1]


def _fils_de_taches(avant: set) -> set[str]:
    return {t.name for t in threading.enumerate() if t not in avant and t.name.startswith("tache-")}


def _ligne(db, nom) -> TacheFond | None:
    db.rollback()
    ligne = db.get(TacheFond, nom)
    if ligne is not None:
        db.refresh(ligne)
    return ligne


class Lente:
    """Fonction de tâche qui attend d'être libérée : compte ses exécutions et celles qui se chevauchent."""

    def __init__(self):
        self.commence, self.liberer = threading.Event(), threading.Event()
        self.executions = self.simultanees = self.max_simultanees = 0
        self._verrou = threading.Lock()

    def __call__(self, passage):
        with self._verrou:
            self.executions += 1
            self.simultanees += 1
            self.max_simultanees = max(self.max_simultanees, self.simultanees)
        self.commence.set()
        self.liberer.wait(10)
        with self._verrou:
            self.simultanees -= 1


def _executeur(app, fonction, nom="essai", intervalle=0.05, role="api", **reglages):
    ex = taches.Executeur(app.state.SessionLocal, dataclasses.replace(app.state.settings, **reglages),
                          [taches.Tache(nom, fonction, intervalle)], role=role)
    ex.PAS_S = 0.02
    return ex


@pytest.fixture
def arreter():
    """Arrête à la fin du test les exécuteurs qu'il a démarrés, quoi qu'il arrive."""
    lances = []
    yield lances.append
    for ex in lances:
        ex.arreter(0.5)


# ---------------------------------------------------------------- verrou par tâche
def test_deux_executeurs_une_seule_execution(app, db):
    lente = Lente()
    un, deux = _executeur(app, lente, role="api"), _executeur(app, lente, role="worker")
    tache = un.taches["essai"]
    fil = threading.Thread(target=un.passe, args=(tache,))
    fil.start()
    assert lente.commence.wait(5)
    # Le bail est tenu par le premier : le second ne fait rien, sans attendre.
    assert deux.passe(deux.taches["essai"]) == ("occupee", None)
    ligne = _ligne(db, "essai")
    assert ligne.detenteur == un.instance and ligne.jeton and as_utc(ligne.bail_expire_at) > utcnow()
    assert un.instance.endswith(":api") and deux.instance.endswith(":worker")
    lente.liberer.set()
    fil.join(5)
    assert lente.executions == 1 and lente.max_simultanees == 1
    ligne = _ligne(db, "essai")
    assert ligne.jeton is None and ligne.detenteur is None and ligne.dernier_detenteur == un.instance
    assert ligne.executions == 1 and ligne.dernier_succes_at is not None and ligne.duree_ms >= 0
    # Bail rendu : le second passe à son tour.
    assert deux.passe(deux.taches["essai"])[0] == "faite"
    assert lente.executions == 2 and _ligne(db, "essai").dernier_detenteur == deux.instance


def test_deux_executeurs_demarres_ne_se_chevauchent_jamais(app, db, arreter):
    """Deux processus qui font tourner la même tâche à court intervalle : jamais deux exécutions à la fois."""
    compte = {"n": 0, "en_cours": 0, "max": 0}
    verrou = threading.Lock()

    def fonction(_p):
        with verrou:
            compte["n"] += 1
            compte["en_cours"] += 1
            compte["max"] = max(compte["max"], compte["en_cours"])
        time.sleep(0.03)
        with verrou:
            compte["en_cours"] -= 1

    un, deux = _executeur(app, fonction, intervalle=0.01), _executeur(app, fonction, intervalle=0.01)
    for ex in (un, deux):
        arreter(ex)
        ex.demarrer()
    fin = time.monotonic() + 5
    while compte["n"] < 6 and time.monotonic() < fin:
        time.sleep(0.02)
    assert un.arreter(5) == [] and deux.arreter(5) == []
    assert compte["n"] >= 6 and compte["max"] == 1
    assert _ligne(db, "essai").executions == compte["n"]


def test_bail_expire_repris(app, db):
    """Processus tué sans rendre son bail : un autre le reprend après l'échéance, pas avant."""
    lente = Lente()
    lente.liberer.set()
    ex = _executeur(app, lente)
    # Bail de 1,5 s : assez long pour que la seconde prise tombe avant l'échéance, même sur une machine de CI lente.
    debut = time.monotonic()
    assert taches.prendre(app.state.SessionLocal, "essai", "machine-morte:1:worker", 1.5) is not None
    assert ex.passe(ex.taches["essai"]) == ("occupee", None) and lente.executions == 0
    time.sleep(max(0.0, 1.6 - (time.monotonic() - debut)))
    assert ex.passe(ex.taches["essai"])[0] == "faite" and lente.executions == 1
    ligne = _ligne(db, "essai")
    assert ligne.reprises == 1 and ligne.dernier_detenteur == ex.instance and ligne.jeton is None


def test_bail_renouvele_pendant_un_passage_long(app, db):
    """Un passage plus long que le bail le garde : il est renouvelé au tiers de sa durée."""
    lente = Lente()
    un, deux = _executeur(app, lente), _executeur(app, lente)
    un.bail_s = deux.bail_s = 0.3
    fil = threading.Thread(target=un.passe, args=(un.taches["essai"],))
    fil.start()
    assert lente.commence.wait(5)
    fin = time.monotonic() + 0.9          # trois fois la durée du bail
    while time.monotonic() < fin:
        assert deux.passe(deux.taches["essai"]) == ("occupee", None)
        time.sleep(0.05)
    lente.liberer.set()
    fil.join(5)
    assert lente.executions == 1 and _ligne(db, "essai").reprises == 0


def test_bail_perdu_resultat_non_inscrit(app, db):
    """Bail repris par un autre pendant le passage (renouvellement impossible) : le résultat tardif n'écrase rien."""
    session = app.state.SessionLocal
    ancien = taches.prendre(session, "essai", "a", 0.05)
    time.sleep(0.1)
    nouveau = taches.prendre(session, "essai", "b", 30)
    assert nouveau and nouveau != ancien
    assert taches.renouveler(session, "essai", ancien, 30) is False
    assert taches.rendre(session, "essai", ancien, 10, None) is False
    assert _ligne(db, "essai").jeton == nouveau and _ligne(db, "essai").detenteur == "b"
    assert taches.rendre(session, "essai", nouveau, 10, None) is True


def test_erreur_d_une_tache_inscrite_sans_son_texte(app, db):
    def en_panne(_p):
        raise RuntimeError("contenu du ticket ACME-1 : secret")

    ex = _executeur(app, en_panne)
    assert ex.passe(ex.taches["essai"])[0] == "erreur"
    ligne = _ligne(db, "essai")
    # Le nom de l'exception seulement : son texte peut contenir une donnée de client, et l'Admin lit cet état.
    assert ligne.derniere_erreur == "RuntimeError" and ligne.echecs == 1 and ligne.jeton is None
    assert ligne.dernier_succes_at is None and ligne.derniere_erreur_at is not None


def test_exclusif_tient_le_bail_hors_du_fil_de_la_tache(app, db):
    ex = _executeur(app, lambda p: None)
    with ex.exclusif("essai", attente_s=1):
        assert ex.passe(ex.taches["essai"]) == ("occupee", None)
        with pytest.raises(taches.Occupee):
            with ex.exclusif("essai", attente_s=0.1):
                pass
    assert ex.passe(ex.taches["essai"])[0] == "faite"


# ---------------------------------------------------------------- arrêt propre
def test_arret_propre_execution_terminee_aucune_nouvelle(app, db, arreter):
    lente = Lente()
    ex = _executeur(app, lente)
    arreter(ex)
    ex.demarrer()
    assert lente.commence.wait(5)
    rendu = {}
    arret = threading.Thread(target=lambda: rendu.update(restantes=ex.arreter(10)))
    arret.start()
    time.sleep(0.2)
    # L'arrêt attend la fin du passage en cours, qui garde son bail jusque-là.
    assert arret.is_alive() and _ligne(db, "essai").jeton is not None
    lente.liberer.set()
    arret.join(5)
    assert rendu == {"restantes": []} and lente.executions == 1
    ligne = _ligne(db, "essai")
    assert ligne.jeton is None and ligne.executions == 1 and ligne.dernier_succes_at is not None
    # Plus aucun passage après l'arrêt, alors que l'intervalle (50 ms) est passé plusieurs fois.
    time.sleep(0.3)
    assert lente.executions == 1 and not [t for t in threading.enumerate() if t.name == "tache-essai"]


def test_arret_borne_le_bail_d_un_passage_bloque_expire_seul(app, db, arreter):
    lente = Lente()
    ex = _executeur(app, lente)
    arreter(ex)
    ex.demarrer()
    assert lente.commence.wait(5)
    debut = time.monotonic()
    assert ex.arreter(0.2) == ["essai"]
    assert time.monotonic() - debut < 2
    # Le passage dure encore : son bail n'est pas rendu (un autre processus ne commence pas pendant ce temps).
    assert _ligne(db, "essai").jeton is not None
    lente.liberer.set()


def test_la_fonction_voit_l_arret(app, arreter):
    """Une tâche à plusieurs unités de travail s'arrête entre deux unités."""
    unites = []

    def fonction(p):
        while not p.arret.is_set() and len(unites) < 1000:
            unites.append(1)
            time.sleep(0.01)

    ex = _executeur(app, fonction)
    arreter(ex)
    ex.demarrer()
    while not unites:
        time.sleep(0.01)
    assert ex.arreter(5) == [] and len(unites) < 1000


def test_reveil_et_sonde_avancent_le_passage(app, arreter):
    """Intervalle long : le passage vient du réveil (même processus) ou de la sonde (changement vu en base)."""
    passages, valeur = [], {"v": 0}
    reveil = threading.Event()
    ex = taches.Executeur(app.state.SessionLocal, app.state.settings, [
        taches.Tache("reveillee", lambda p: passages.append("reveillee"), 3600, reveil=reveil),
        taches.Tache("sondee", lambda p: passages.append("sondee"), 3600, sonde=lambda: valeur["v"])])
    ex.PAS_S, ex.SONDE_S = 0.02, 0.05
    arreter(ex)
    ex.demarrer()
    time.sleep(0.2)
    assert passages == []
    reveil.set()
    valeur["v"] = 1
    fin = time.monotonic() + 5
    while len(passages) < 2 and time.monotonic() < fin:
        time.sleep(0.02)
    assert sorted(passages) == ["reveillee", "sondee"]


# ---------------------------------------------------------------- registre et modes
def test_registre_declare_chaque_tache_une_fois(settings):
    complet = dataclasses.replace(settings, mode="console", taches="worker", llm_actif=True, syslog_host="127.0.0.1",
                                  smtp_host="127.0.0.1", sync_interval_s=15, notify_retry_interval_s=300,
                                  astreinte_tick_s=60, reglages_seuil_s=3600, wazuh_agents_poll_s=300,
                                  wazuh5_poll_s=60, rattrapage_poll_s=60, audit_controle_s=86400)
    reg = {t.nom: t for t in taches.registre(complet)}
    assert list(reg) == ["notifications-envoi", "notifications-relance", "astreinte", "reglages-seuils", "parc-wazuh",
                         "findings-wazuh5", "rattrapage-wazuh4", "analyse-llm", "synchro-portails", "export-audit",
                         "controle-journal", "demandes-api"]
    assert all(t.active for t in reg.values())
    assert {n: t.intervalle_s for n, t in reg.items()} == {
        "notifications-envoi": 2, "notifications-relance": 300, "astreinte": 60, "reglages-seuils": 3600,
        "parc-wazuh": 300, "findings-wazuh5": 60, "rattrapage-wazuh4": 60, "analyse-llm": 5, "synchro-portails": 15, "export-audit": 2, "controle-journal": 300,
        "demandes-api": 1}
    # Tout-en-un, tâches dans l'API : ni relève de la boîte d'envoi ni demandes (l'API envoie elle-même), ni
    # synchronisation (pas de portail séparé), ni analyse ni export sans leur réglage.
    simple = {t.nom: t.active for t in taches.registre(dataclasses.replace(settings, notify_retry_interval_s=300))}
    assert [n for n, actif in simple.items() if actif] == ["notifications-relance"]
    # Une commande en ligne : plus rien d'actif.
    assert not any(t.active for t in taches.registre(sans_taches_de_fond(complet)))


def test_mode_des_taches_par_defaut_et_regle(settings, monkeypatch):
    monkeypatch.delenv("KERYX_TACHES", raising=False)
    monkeypatch.delenv("KERYX_MODE", raising=False)
    base = Settings(secret_key=SECRET_KEY)
    assert base.taches == "" and mode_taches(base) == "api"                      # tout-en-un : comportement inchangé
    assert mode_taches(dataclasses.replace(base, mode="console")) == "worker"   # ADR-0041, décision 5
    assert mode_taches(dataclasses.replace(base, mode="portail", portail_client="ACME")) == "api"
    assert mode_taches(dataclasses.replace(base, mode="console", taches="api")) == "api"
    assert mode_taches(dataclasses.replace(base, taches="worker")) == "worker"
    assert mode_taches(sans_taches_de_fond(base)) == "aucune"
    monkeypatch.setenv("KERYX_TACHES", " Worker ")
    assert mode_taches(Settings(secret_key=SECRET_KEY)) == "worker"
    with pytest.raises(RuntimeError, match="KERYX_TACHES"):
        create_app(dataclasses.replace(settings, taches="parfois"))


def test_mode_console_aucune_tache_dans_l_api(settings, db):
    """Console, sans réglage KERYX_TACHES : l'API servie ne démarre aucun fil de tâche, le worker les porte."""
    console = dataclasses.replace(settings, mode="console", taches="", llm_actif=True, smtp_host="127.0.0.1",
                                  syslog_host="127.0.0.1", sync_interval_s=5, notify_retry_interval_s=5,
                                  astreinte_tick_s=5, reglages_seuil_s=5, wazuh_agents_poll_s=5)
    avant = set(threading.enumerate())
    api = create_app(console)
    assert _fils_de_taches(avant) == set()                   # construire l'application ne démarre jamais rien
    with TestClient(api) as c:                               # cycle de vie complet : démarrage puis arrêt
        assert c.get("/healthz").status_code == 200
        assert _fils_de_taches(avant) == set() and api.state.taches._demarre is False
    db.rollback()
    assert db.scalars(select(TacheFond)).all() == []
    # Même console, tâches réglées dans l'API : elles démarrent avec le serveur et s'arrêtent avec lui.
    avant = set(threading.enumerate())
    api = create_app(dataclasses.replace(console, taches="api", sync_interval_s=300, notify_retry_interval_s=300,
                                         astreinte_tick_s=300, reglages_seuil_s=300, wazuh_agents_poll_s=300,
                                         llm_poll_s=300, syslog_poll_s=300))
    with TestClient(api):
        assert _fils_de_taches(avant) == {"tache-notifications-relance", "tache-astreinte", "tache-reglages-seuils",
                                          "tache-parc-wazuh", "tache-analyse-llm", "tache-synchro-portails",
                                          "tache-export-audit"}
    assert _fils_de_taches(avant) == set()
    db.rollback()
    assert {ligne.nom for ligne in db.scalars(select(TacheFond))} == {
        "notifications-relance", "astreinte", "reglages-seuils", "parc-wazuh", "analyse-llm", "synchro-portails",
        "export-audit"}
    assert all(ligne.jeton is None and ligne.inscrite_at for ligne in db.scalars(select(TacheFond)))


def test_tout_en_un_les_taches_restent_dans_l_api(settings):
    avant = set(threading.enumerate())
    api = create_app(dataclasses.replace(settings, taches="", notify_retry_interval_s=300))
    with TestClient(api):
        assert _fils_de_taches(avant) == {"tache-notifications-relance"}
    assert _fils_de_taches(avant) == set()


# ---------------------------------------------------------------- mode worker : l'API n'envoie rien
@pytest.fixture
def smtp(settings, monkeypatch):
    FakeSMTP.sent, FakeSMTP.fail = [], False
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    settings.smtp_host = "smtp.example.eu"


def test_mode_worker_l_api_laisse_la_boite_d_envoi_au_worker(settings, smtp, db, request):
    api = create_app(dataclasses.replace(settings, taches="worker"))
    world = request.getfixturevalue("world")
    _contacts(db, world)
    assert ingest(api, world["keys"]["ACME"], ALERT_SSH_BRUTEFORCE).status_code == 201
    db.rollback()
    assert FakeSMTP.sent == []                               # aucune connexion au relais depuis l'API
    assert {n.status for n in db.scalars(select(Notification))} == {"en_attente"}
    # Le worker relève la boîte d'envoi : mêmes prises atomiques, même registre.
    ex = api.state.taches
    assert ex.taches["notifications-envoi"].active
    assert ex.passe(ex.taches["notifications-envoi"])[0] == "faite"
    db.rollback()
    db.expire_all()
    assert len(FakeSMTP.sent) == 2 and {n.status for n in db.scalars(select(Notification))} == {"envoye"}
    assert ex.passe(ex.taches["notifications-envoi"])[0] == "faite" and len(FakeSMTP.sent) == 2      # rien en double


def test_mode_worker_code_d_activation_rendu_a_l_admin(settings, smtp, db, request):
    """L'API n'écrit pas au relais et le code ne va pas en clair dans la boîte d'envoi : remise par l'Admin."""
    api = create_app(dataclasses.replace(settings, taches="worker"))
    request.getfixturevalue("world")
    from keryx.models import User
    u = db.query(User).filter_by(username="analyst_acme").one()
    u.email = "analyste@soc.example"
    db.commit()
    r = login(api, db, "admin").post("/api/v1/admin/users/analyst_acme/reset-2fa")
    assert r.status_code == 200 and r.json()["activation"] == "administrateur" and r.json()["enrollment_code"]
    assert FakeSMTP.sent == []


@pytest.fixture
def hook(tmp_path, settings):
    d = tmp_path / "pki"
    d.mkdir()
    h = FakeWebhook(d)
    settings.astreinte_allow_loopback, settings.astreinte_ca_file = True, h.ca
    yield h
    h.stop()


def test_mode_worker_essai_d_un_canal_fait_par_le_worker(settings, db, hook, monkeypatch, arreter, request):
    api = create_app(dataclasses.replace(settings, taches="worker"))
    request.getfixturevalue("world")
    adm = login(api, db, "admin")
    c = _canal(adm, "essai", f"{hook.url}/t")
    # Worker arrêté : la demande est abandonnée après le délai de prise, rien ne part, l'Admin est prévenu.
    monkeypatch.setattr(taches, "DEMANDE_PRISE_S", 0.3)
    r = adm.post(f"/api/v1/admin/canaux/{c['id']}/essai")
    assert r.status_code == 503 and "worker" in r.json()["detail"] and hook.requests == []
    db.rollback()
    assert [d.statut for d in db.scalars(select(TacheDemande))] == ["perimee"]
    # Une demande abandonnée n'est pas faite plus tard par le worker.
    worker = create_app(dataclasses.replace(settings, taches="worker"))
    ex = worker.state.taches
    ex.nommer("worker")
    ex.restreindre(["demandes-api"])
    assert ex.une_fois() == {"demandes-api": "faite"} and hook.requests == []
    # Worker en marche : il fait l'envoi, l'API rend son résultat.
    monkeypatch.setattr(taches, "DEMANDE_PRISE_S", 10)
    ex.taches["demandes-api"].intervalle_s = 0.05
    ex.PAS_S = 0.02
    arreter(ex)
    ex.demarrer()
    r = adm.post(f"/api/v1/admin/canaux/{c['id']}/essai")
    assert r.status_code == 200 and r.json() == {"statut": "envoye", "code": 200}
    assert len(hook.requests) == 1 and hook.json()["type"] == "keryx.essai"
    db.rollback()
    demande = db.scalars(select(TacheDemande).where(TacheDemande.statut == "fait")).one()
    assert demande.type == "essai_canal" and demande.demandee_par == "admin" and demande.params["canal_id"] == c["id"]
    aud = db.scalars(select(AuditEntry).where(AuditEntry.action == "astreinte.canal_essai").order_by(AuditEntry.seq)).all()
    assert aud[-1].details == {"statut": "envoye", "code": 200} and aud[-1].actor == "admin"


def test_demandes_trop_anciennes_perimees_puis_purgees(app, db):
    from datetime import timedelta
    faites = []
    fonctions = {"essai": lambda params: faites.append(params) or {"ok": True}, "panne": lambda params: 1 / 0}
    recente = taches.demander(app.state.SessionLocal, "essai", {"n": 1}, "admin")
    panne = taches.demander(app.state.SessionLocal, "panne", {}, "admin")
    db.add(TacheDemande(type="essai", params={"n": 2}, statut="en_attente", demandee_par="admin",
                        created_at=utcnow() - timedelta(seconds=taches.DEMANDE_PEREMPTION_S + 5)))
    db.add(TacheDemande(type="essai", params={"n": 3}, statut="fait", demandee_par="admin",
                        created_at=utcnow() - timedelta(days=2)))
    db.commit()
    assert taches.traiter_demandes(app.state.SessionLocal, fonctions, threading.Event()) == 2
    assert faites == [{"n": 1}]
    db.rollback()
    etats = {(d.type, d.params.get("n")): d.statut for d in db.scalars(select(TacheDemande))}
    assert etats == {("essai", 1): "fait", ("panne", None): "echec", ("essai", 2): "perimee"}     # la vieille est purgée
    assert taches.attendre_resultat(app.state.SessionLocal, recente, 1) == {"ok": True}
    assert taches.attendre_resultat(app.state.SessionLocal, panne, 1) is None
    assert db.get(TacheDemande, panne).resultat == {"erreur": "ZeroDivisionError"}


# ---------------------------------------------------------------- synchronisation des portails
def test_synchronisation_sous_le_bail_de_sa_tache(settings, db, world, monkeypatch):
    console = create_app(dataclasses.replace(settings, mode="console", sync_interval_s=15))
    acme = world["tenants"]["ACME"]
    p = Portail(tenant_id=acme.id, url="https://10.30.0.11:8443", adresse="https://acme.portail.exemple.fr")
    db.add(p)
    db.commit()
    appels = []

    def faux_cycle(app, SessionLocal, st, box, portail_id, ouvrir=None, complet=None):
        appels.append((portail_id, complet))
        return {"ok": True, "envoyes": 3, "retires": 0, "saisies": 1, "audit": 2, "tickets_recus": {"x"}}

    monkeypatch.setattr(synchro, "synchroniser", faux_cycle)
    ex = console.state.taches
    assert synchro.tete_file(console.state.SessionLocal) == 0
    adm = login(console, db, "admin")       # une écriture de la console (compte modifié) entre dans la file d'envoi
    tete = synchro.tete_file(console.state.SessionLocal)
    assert tete >= 1 and ex.taches["synchro-portails"].sonde() == tete
    assert ex.taches["synchro-portails"].reveil is console.state.reveil_synchro
    # La tâche : un cycle par portail actif, sans forcer le cycle complet.
    assert ex.passe(ex.taches["synchro-portails"])[0] == "faite" and appels == [(p.id, None)]
    # Le bouton de l'Admin prend le bail de la tâche : pendant un passage, il répond sans lancer un second cycle.
    monkeypatch.setattr(routes_portails, "ATTENTE_BAIL_S", 0.3)
    jeton = taches.prendre(console.state.SessionLocal, "synchro-portails", "autre-machine:1:worker", 30)
    r = adm.post("/api/v1/admin/portails/ACME/synchroniser")
    assert r.status_code == 200 and r.json()["ok"] is False and "déjà en cours" in r.json()["erreur"]
    assert len(appels) == 1
    assert taches.rendre(console.state.SessionLocal, "synchro-portails", jeton, 1, None)
    r = adm.post("/api/v1/admin/portails/ACME/synchroniser")
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["envoyes"] == 3 and r.json()["saisies"] == 1
    assert appels[-1] == (p.id, True)
    ligne = _ligne(db, "synchro-portails")
    assert ligne.jeton is None and ligne.executions == 3


def test_arret_vu_entre_deux_portails(settings, db, world, monkeypatch):
    console = create_app(dataclasses.replace(settings, mode="console"))
    for cle in ("ACME", "DELTA"):
        db.add(Portail(tenant_id=world["tenants"][cle].id, url="https://10.30.0.11:8443",
                       adresse="https://portail.exemple.fr"))
    db.commit()
    arret, appels = threading.Event(), []

    def faux_cycle(app, SessionLocal, st, box, portail_id, ouvrir=None, complet=None):
        appels.append(portail_id)
        arret.set()                         # l'arrêt du processus arrive pendant le premier portail
        return {"ok": True}

    monkeypatch.setattr(synchro, "synchroniser", faux_cycle)
    assert synchro.cycle(console, console.state.SessionLocal, console.state.settings, console.state.box, arret) == 1
    assert len(appels) == 1


# ---------------------------------------------------------------- commande keryx worker
@pytest.fixture
def env_worker(settings, app, monkeypatch):
    monkeypatch.setenv("KERYX_DATABASE_URL", settings.database_url)
    monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("KERYX_ATTACHMENTS_DIR", settings.attachments_dir)
    monkeypatch.setenv("KERYX_WEB_DIST", settings.web_dist)
    monkeypatch.setenv("KERYX_COOKIE_SECURE", "false")
    monkeypatch.setenv("KERYX_AUTO_CREATE_SCHEMA", "true")
    monkeypatch.setenv("KERYX_TACHES", "worker")
    monkeypatch.delenv("KERYX_MODE", raising=False)
    for nom in ("KERYX_NOTIFY_RETRY_S", "KERYX_ASTREINTE_TICK_S", "KERYX_REGLAGES_SEUIL_S", "KERYX_WAZUH_AGENTS_POLL_S"):
        monkeypatch.setenv(nom, "3600")
    return monkeypatch


def test_commande_worker_une_iteration(env_worker, db, capsys):
    avant = set(threading.enumerate())
    assert cli.main(["worker", "--une-fois"]) == 0
    sortie = capsys.readouterr().out.splitlines()
    assert sortie == ["notifications-envoi : faite", "notifications-relance : faite", "astreinte : faite",
                      "reglages-seuils : faite", "parc-wazuh : faite", "findings-wazuh5 : faite",
                      "rattrapage-wazuh4 : faite", "controle-journal : faite", "demandes-api : faite"]
    assert _fils_de_taches(avant) == set()
    db.rollback()
    lignes = {ligne.nom: ligne for ligne in db.scalars(select(TacheFond))}
    assert set(lignes) == {"notifications-envoi", "notifications-relance", "astreinte", "reglages-seuils",
                           "parc-wazuh", "findings-wazuh5", "rattrapage-wazuh4", "controle-journal", "demandes-api"}
    assert all(ligne.executions == 1 and ligne.jeton is None and ligne.dernier_succes_at
               and ligne.dernier_detenteur.endswith(":worker") for ligne in lignes.values())
    # Une seule tâche, à la demande.
    assert cli.main(["worker", "--une-fois", "--seulement", "astreinte"]) == 0
    assert capsys.readouterr().out.splitlines() == ["astreinte : faite"]
    assert cli.main(["worker", "--une-fois", "--seulement", "inconnue"]) == 2
    assert "Tâche inconnue : inconnue" in capsys.readouterr().err


def test_commande_worker_refusee_quand_l_api_porte_les_taches(env_worker, capsys):
    env_worker.setenv("KERYX_TACHES", "api")
    assert cli.main(["worker", "--une-fois"]) == 2
    assert "KERYX_TACHES=worker" in capsys.readouterr().err
    env_worker.setenv("KERYX_TACHES", "jamais")
    assert cli.main(["worker", "--une-fois"]) == 2
    assert "valeur inconnue" in capsys.readouterr().err


def test_commande_worker_etat_sonde_du_conteneur(env_worker, db, capsys):
    # Aucun worker n'a jamais tourné sur cette base : les tâches actives sont en retard.
    assert cli.main(["worker", "--etat"]) == 1
    assert "notifications-envoi : en retard" in capsys.readouterr().out
    assert cli.main(["worker", "--une-fois"]) == 0
    capsys.readouterr()
    assert cli.main(["worker", "--etat"]) == 0
    sortie = capsys.readouterr().out
    assert "mode worker" in sortie and "notifications-envoi : à jour" in sortie and "analyse-llm" not in sortie
    # Plus aucun passage depuis trois intervalles : la sonde échoue.
    from datetime import timedelta
    ligne = db.get(TacheFond, "notifications-envoi")
    ligne.dernier_debut_at = ligne.inscrite_at = utcnow() - timedelta(seconds=3 * 2 + taches.MARGE_RETARD_S + 5)
    db.commit()
    assert cli.main(["worker", "--etat"]) == 1
    assert "notifications-envoi : en retard" in capsys.readouterr().out


def test_travailleur_llm_rattache_au_registre(env_worker, db, capsys):
    """La commande historique reste : c'est un worker limité à l'analyse, même avec KERYX_LLM_POLL_S=0 et les tâches
    dans l'API."""
    env_worker.setenv("KERYX_TACHES", "api")
    env_worker.setenv("KERYX_LLM_ACTIF", "true")
    env_worker.setenv("KERYX_LLM_POLL_S", "0")
    assert cli.main(["travailleur-llm", "--une-fois"]) == 0
    assert capsys.readouterr().out.splitlines() == ["analyse-llm : faite"]
    ligne = _ligne(db, "analyse-llm")
    assert ligne.executions == 1 and ligne.jeton is None and ligne.dernier_detenteur.endswith(":worker")


def test_worker_arret_propre_sur_sigterm(settings, app, db, tmp_path):
    """Processus réel : prêt, puis SIGTERM. Il sort avec le code 0, sans bail tenu."""
    env = {**os.environ, "KERYX_DATABASE_URL": settings.database_url, "KERYX_SECRET_KEY": SECRET_KEY,
           "KERYX_ATTACHMENTS_DIR": settings.attachments_dir, "KERYX_WEB_DIST": settings.web_dist,
           "KERYX_TACHES": "worker", "KERYX_NOTIFY_ENVOI_S": "1", "PYTHONUNBUFFERED": "1"}
    env.pop("KERYX_MODE", None)
    p = subprocess.Popen([sys.executable, "-m", "keryx.cli", "worker"], cwd=str(RACINE), env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline().startswith("Worker prêt")
        fin = time.monotonic() + 20
        while time.monotonic() < fin:           # au moins un passage de la relève de la boîte d'envoi
            ligne = _ligne(db, "notifications-envoi")
            if ligne is not None and ligne.executions >= 1:
                break
            time.sleep(0.1)
        assert _ligne(db, "notifications-envoi").executions >= 1
        p.send_signal(signal.SIGTERM)
        sortie, erreurs = p.communicate(timeout=30)
    finally:
        if p.poll() is None:
            p.kill()
    assert p.returncode == 0, erreurs
    assert "Worker arrêté : passages terminés, baux rendus." in sortie
    db.rollback()
    lignes = db.scalars(select(TacheFond)).all()
    assert lignes and all(ligne.jeton is None for ligne in lignes)
    assert any((ligne.dernier_detenteur or "").endswith(":worker") for ligne in lignes)   # une tâche jamais passée n'a pas de détenteur


# ---------------------------------------------------------------- État du système
def test_etat_du_systeme_montre_les_taches(settings, db, request):
    api = create_app(dataclasses.replace(settings, notify_retry_interval_s=300, astreinte_tick_s=60))
    request.getfixturevalue("world")
    adm = login(api, db, "admin")
    etat = adm.get("/api/v1/admin/system").json()["taches"]
    assert etat["mode"] == "api" and etat["processus"].endswith(":api")
    par_nom = {t["nom"]: t for t in etat["liste"]}
    assert len(par_nom) == 12 and par_nom["analyse-llm"]["active"] is False
    relance = par_nom["notifications-relance"]
    assert relance["active"] and relance["intervalle_s"] == 300 and relance["variable"] == "KERYX_NOTIFY_RETRY_S"
    # Jamais exécutée ni inscrite : signalée (aucun processus ne porte les tâches).
    assert relance["en_retard"] and relance["dernier_debut_at"] is None and etat["en_retard"] == [
        "notifications-relance", "astreinte"]
    # Un passage réussi, un passage en erreur.
    ex = api.state.taches
    assert ex.passe(ex.taches["notifications-relance"])[0] == "faite"
    ex.taches["astreinte"].fonction = lambda p: 1 / 0
    assert ex.passe(ex.taches["astreinte"])[0] == "erreur"
    etat = adm.get("/api/v1/admin/system").json()["taches"]
    par_nom = {t["nom"]: t for t in etat["liste"]}
    relance, astreinte = par_nom["notifications-relance"], par_nom["astreinte"]
    assert etat["en_retard"] == [] and not relance["en_retard"] and not relance["en_echec"] and not relance["en_cours"]
    assert relance["executions"] == 1 and relance["dernier_succes_at"].endswith("Z") and relance["duree_ms"] >= 0
    assert relance["dernier_detenteur"] == ex.instance and relance["detenteur"] is None
    assert astreinte["en_echec"] and astreinte["derniere_erreur"] == "ZeroDivisionError" and astreinte["echecs"] == 1
    # Un passage en cours : le processus qui tient le bail est nommé.
    lente = Lente()
    ex.taches["notifications-relance"].fonction = lente
    fil = threading.Thread(target=ex.passe, args=(ex.taches["notifications-relance"],))
    fil.start()
    assert lente.commence.wait(5)
    relance = {t["nom"]: t for t in adm.get("/api/v1/admin/system").json()["taches"]["liste"]}["notifications-relance"]
    assert relance["en_cours"] and relance["detenteur"] == ex.instance and relance["bail_expire_at"].endswith("Z")
    lente.liberer.set()
    fil.join(5)
    # L'état n'est lisible que par l'Admin.
    assert login(api, db, "manager").get("/api/v1/admin/system").status_code == 403


def test_export_du_journal_pilote_par_le_registre(settings, db):
    """L'export syslog est une tâche du registre : échec visible dans son état, recul repris de l'exportateur."""
    api = create_app(dataclasses.replace(settings, syslog_host="127.0.0.1", syslog_port=9, syslog_transport="tcp"))
    ex, export = api.state.taches, api.state.export_audit
    tache = ex.taches["export-audit"]
    assert tache.active and tache.reveil is export.reveil and export._fil is None
    from keryx import audit
    with api.state.SessionLocal() as s:
        audit.record(s, "essai", "essai.action", None, None, None, {})
        s.commit()
    etat, passage = ex.passe(tache)
    assert etat == "erreur" and passage.erreur == "EnvoiSyslogRefuse" and passage.ferme and passage.attente >= 1
    assert _ligne(db, "export-audit").derniere_erreur == "EnvoiSyslogRefuse"
    export.arreter()


# ---------------------------------------------------------------- kit Docker
def test_kit_docker_service_worker():
    """Contrôle des fichiers du kit : même image et mêmes réglages que l'API, aucun port, aucun réseau du reverse
    proxy ; en console, les certificats et le réseau de synchronisation vont au worker seul."""
    import yaml
    kit = RACINE / "deploy" / "docker"
    base = yaml.safe_load((kit / "docker-compose.yml").read_text())
    worker, api = base["services"]["worker"], base["services"]["keryx"]
    assert worker["profiles"] == ["worker"] and worker["command"] == ["python", "-m", "keryx.cli", "worker"]
    assert worker["image"] == api["image"] and worker["user"] == api["user"] and worker["read_only"] is True
    assert worker["cap_drop"] == ["ALL"] and "ports" not in worker
    assert set(worker["networks"]) == {"keryx-postgres", "keryx-clamav", "keryx-garage", "keryx-sortie", "keryx-modele"}
    # Réseau dédié au modèle (ADR-0041) : interne, le worker seul y est, jamais l'API exposée à l'équipe.
    assert base["networks"]["keryx-modele"]["internal"] is True and "keryx-modele" not in api["networks"]
    assert [n for n, s in base["services"].items() if "keryx-modele" in (s.get("networks") or {})] == ["worker"]
    # Les deux services lisent les mêmes réglages : seul ce qui ne sert qu'au serveur HTTP manque au worker.
    assert set(api["environment"]) - set(worker["environment"]) == {"FORWARDED_ALLOW_IPS", "KERYX_COOKIE_SECURE", "WEB_CONCURRENCY",
                                                                     "KERYX_API_FILS"}      # processus et fils de l'API seulement
    assert {"KERYX_TACHES", "KERYX_TACHES_BAIL_S", "KERYX_TACHES_ARRET_S", "KERYX_NOTIFY_ENVOI_S", "KERYX_PUBLIC_URL",
            "KERYX_SMTP_HOST", "KERYX_LLM_URL", "KERYX_SYSLOG_HOST"} <= set(worker["environment"])
    assert worker["healthcheck"]["test"] == ["CMD", "python", "-m", "keryx.cli", "worker", "--etat"]
    assert worker["depends_on"] == {"keryx": {"condition": "service_healthy"}}       # migrations faites par l'API
    assert worker["stop_grace_period"] == api["stop_grace_period"] == "40s"
    assert Settings(secret_key=SECRET_KEY).taches_arret_s < 40
    console = yaml.safe_load((kit / "docker-compose.console.yml").read_text())["services"]
    assert console["keryx"]["environment"]["KERYX_MODE"] == console["worker"]["environment"]["KERYX_MODE"] == "console"
    assert "KERYX_SYNC_CERT" in console["worker"]["environment"] and "KERYX_SYNC_CERT" not in console["keryx"]["environment"]
    assert "synchro-sortie" in console["worker"]["networks"] and "networks" not in console["keryx"]
    assert "volumes" not in console["keryx"] and console["worker"]["volumes"] == ["./synchro:/etc/keryx/synchro:ro"]
    install = (kit / "install.sh").read_text()
    assert 'PROFILS_CONNUS="antivirus sso objets sauvegarde worker"' in install
    assert "env_ajouter KERYX_TACHES worker" in install and "sain worker" in install
    assert "KERYX_TACHES" in (kit / ".env.example").read_text()
