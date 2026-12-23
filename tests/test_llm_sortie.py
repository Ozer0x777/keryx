"""Appel sortant vers le serveur du modèle de langage (ADR-0039, complément du 22/12/2026) : aucune redirection suivie,
clé d'API jamais renvoyée ailleurs, ni ftp ni mandataire d'environnement, échéance totale, réponse bornée, et contrôle
de KERYX_LLM_URL au démarrage et à chaque appel. Contre un faux serveur de modèle hostile (tests/fake_llm.py)."""
import dataclasses
import logging
import time
import urllib.error

import pytest
from sqlalchemy import select

from keryx import analyse_llm
from keryx.api import create_app
from keryx.cli import main as cli_main
from keryx.config import Settings
from keryx.models import AnalyseLlm, Comment

from .conftest import ALERT_SSH_BRUTEFORCE, SECRET_KEY, ingest, login
from .fake_llm import CLE, REDIRECTIONS, FakeLlm, FauxFtp, Temoin

MESSAGES = [{"role": "system", "content": "x"}, {"role": "user", "content": "<donnees>secret du ticket</donnees>"}]


@pytest.fixture
def temoin():
    srv = Temoin().start()
    yield srv
    srv.stop()


@pytest.fixture
def modele(temoin):
    srv = FakeLlm(cible=temoin.url_autre_origine + "/vol").start()
    yield srv
    srv.stop()


def reglages(modele, **kw) -> Settings:
    return dataclasses.replace(Settings(), **{"llm_actif": True, "llm_url": modele.url, "llm_cle_api": CLE, "llm_delai_s": 5, **kw})


# ------------------------------------------------------------------------------------------------ appel nominal
def test_appel_nominal_cle_et_chemin(modele, temoin):
    rep = analyse_llm.appeler_modele(reglages(modele), MESSAGES)
    assert rep["choices"][0]["message"]["content"].startswith("{")
    recu = modele.requests[0]
    assert recu["path"] == "/v1/chat/completions" and recu["authorization"] == "Bearer " + CLE
    assert temoin.requests == []
    # un préfixe de chemin est conservé, la barre finale ne compte pas
    analyse_llm.appeler_modele(reglages(modele, llm_url=modele.url + "/prefixe/"), MESSAGES)
    assert modele.requests[1]["path"] == "/prefixe/v1/chat/completions"


# ------------------------------------------------------------------------------------------------ redirections
@pytest.mark.parametrize("code", REDIRECTIONS)
def test_aucune_redirection_suivie_et_cle_jamais_renvoyee(modele, temoin, code):
    """Le serveur du modèle renvoie vers une autre origine : Keryx s'arrête là. Le second serveur ne reçoit ni
    requête, ni clé d'API, et sa réponse n'est jamais prise pour celle du modèle. [RFC 9110, section 15.4]"""
    modele.mode = f"redirect_{code}"
    with pytest.raises(RuntimeError, match="redirection : Keryx ne la suit pas") as exc:
        analyse_llm.appeler_modele(reglages(modele), MESSAGES)
    assert not isinstance(exc.value, analyse_llm.ModeleInjoignable)       # erreur définitive : pas de nouvel essai sans fin
    assert len(modele.requests) == 1
    assert temoin.requests == []
    assert all(r["authorization"] is None for r in temoin.requests)


def test_redirection_vers_ftp_non_suivie(modele):
    ftp = FauxFtp()
    try:
        modele.mode, modele.cible = "redirect_ftp", ftp.url
        with pytest.raises(RuntimeError, match="redirection"):
            analyse_llm.appeler_modele(reglages(modele), MESSAGES)
        time.sleep(0.5)
        assert ftp.connexions == 0
    finally:
        ftp.stop()


def test_ouvreur_sans_gestionnaire_par_defaut():
    """Ni redirection, ni mandataire, ni ftp, ni file, ni data : seuls http et https s'ouvrent."""
    noms = {type(g).__name__ for g in analyse_llm._ouvreur([]).handlers}
    assert noms == {"_GestionnaireHttp", "_GestionnaireHttps", "HTTPDefaultErrorHandler", "HTTPErrorProcessor", "UnknownHandler"}
    for adresse in ("ftp://127.0.0.1:1/x", "file:///etc/hostname", "data:text/plain,x"):
        with pytest.raises(urllib.error.URLError):
            analyse_llm._ouvreur([]).open(adresse, timeout=2)


def test_analyse_en_erreur_avec_le_motif_redirection(settings, db, world, alert, modele, temoin):
    app = create_app(dataclasses.replace(settings, llm_actif=True, llm_poll_s=0, llm_url=modele.url, llm_cle_api=CLE, llm_delai_s=5))
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    modele.mode = "redirect_302"
    a = analyse_llm.traiter_suivante(app.state.SessionLocal, app.state.settings)
    assert a.statut == "erreur" and "redirection" in a.erreur and "KERYX_LLM_URL" in a.erreur
    assert temoin.requests == []
    db.rollback()
    assert db.scalars(select(Comment).where(Comment.source == "llm")).all() == []
    # relance par un analyste, serveur revenu à la normale : l'analyse aboutit par le vrai chemin HTTP
    modele.mode = "ok"
    assert login(app, db, "analyst_acme").post("/api/v1/tickets/ACME-1/analyses").status_code == 201
    assert analyse_llm.traiter_suivante(app.state.SessionLocal, app.state.settings).statut == "terminee"
    db.rollback()
    assert len(db.scalars(select(Comment).where(Comment.source == "llm")).all()) == 1
    assert sorted(x.statut for x in db.scalars(select(AnalyseLlm))) == ["erreur", "terminee"]


# ------------------------------------------------------------------------------------------------ mandataire
def test_mandataire_d_environnement_ignore(modele, temoin, monkeypatch):
    for nom in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(nom, temoin.url)
    for nom in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(nom, raising=False)
    rep = analyse_llm.appeler_modele(reglages(modele), MESSAGES)
    assert "TEMOIN" not in rep["choices"][0]["message"]["content"]
    assert len(modele.requests) == 1 and temoin.requests == []


# ------------------------------------------------------------------------------------------------ échéance, taille
@pytest.mark.parametrize("mode", ["lent", "lent_entetes"])
def test_echeance_totale_face_au_goutte_a_goutte(modele, mode):
    """Un octet (ou une ligne d'en-tête) toutes les 0,2 s : aucune lecture ne dépasse le délai, mais l'appel entier est
    borné par KERYX_LLM_DELAI_S. Le travailleur unique ne reste pas gelé."""
    modele.mode = mode
    debut = time.monotonic()
    with pytest.raises(RuntimeError, match="Délai dépassé") as exc:
        analyse_llm.appeler_modele(reglages(modele, llm_delai_s=1), MESSAGES)
    assert time.monotonic() - debut < 3.5
    assert not isinstance(exc.value, analyse_llm.ModeleInjoignable)


def test_file_non_gelee_par_un_serveur_lent(settings, db, world, alert, modele):
    app = create_app(dataclasses.replace(settings, llm_actif=True, llm_poll_s=0, llm_url=modele.url, llm_delai_s=1))
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    modele.mode = "lent"
    debut = time.monotonic()
    a = analyse_llm.traiter_suivante(app.state.SessionLocal, app.state.settings)
    assert a.statut == "erreur" and "Délai dépassé" in a.erreur and time.monotonic() - debut < 5
    assert analyse_llm.traiter_suivante(app.state.SessionLocal, app.state.settings) is None      # file libre


def test_reponse_geante_refusee_et_autres_pannes(modele):
    modele.mode = "geant"
    with pytest.raises(RuntimeError, match="trop volumineuse"):
        analyse_llm.appeler_modele(reglages(modele), MESSAGES)
    modele.mode = "junk"
    with pytest.raises(RuntimeError, match="illisible"):
        analyse_llm.appeler_modele(reglages(modele), MESSAGES)
    modele.mode = "503"
    with pytest.raises(analyse_llm.ModeleInjoignable, match="503"):
        analyse_llm.appeler_modele(reglages(modele), MESSAGES)
    modele.stop()
    with pytest.raises(analyse_llm.ModeleInjoignable, match="injoignable"):
        analyse_llm.appeler_modele(reglages(modele), MESSAGES)


# ------------------------------------------------------------------------------------------------ KERYX_LLM_URL
REFUS = [
    ("ftp://127.0.0.1:2121/x", False, "http:// ou https://"),
    ("file:///etc/hostname", False, "http:// ou https://"),
    ("gopher://127.0.0.1", False, "http:// ou https://"),
    ("127.0.0.1:18085", False, "http:// ou https://"),
    ("http://utilisateur:motdepasse@127.0.0.1:18085", False, "identifiants"),
    ("http://127.0.0.1:18085/prefixe?x=1", False, "paramètres"),
    ("http://127.0.0.1:18085/#frag", False, "fragment"),
    ("", False, "vide"),
    ("   ", False, "vide"),
    ("http://", False, "nom d'hôte"),
    ("http://127.0.0.1:0", False, "port"),
    ("http://127.0.0.1:99999", False, "invalide"),
    ("http://127.0.0.1:18085/a/../b", False, "chemin"),
    ("http://nom_invalide!:18085", False, "nom d'hôte invalide"),
    ("http://93.184.216.34:18085", False, "adresse publique"),              # publique sans dérogation
    ("https://93.184.216.34", False, "adresse publique"),
    ("https://[2606:4700:4700::1111]", False, "adresse publique"),
    ("http://93.184.216.34:18085", True, "https obligatoire"),              # publique en http, même avec la dérogation
    ("http://169.254.169.254", True, "lien local"),                         # métadonnées : jamais, dérogation ou non
    ("https://169.254.169.254", True, "lien local"),
    ("http://0.0.0.0:18085", False, "non spécifiée"),
    ("http://[::ffff:93.184.216.34]:18085", False, "adresse publique"),
]


@pytest.mark.parametrize("adresse,derogation,motif", REFUS)
def test_adresse_du_modele_refusee(settings, adresse, derogation, motif):
    with pytest.raises(analyse_llm.AdresseModeleRefusee, match=motif) as exc:
        analyse_llm.controler_url(adresse, derogation)
    assert "motdepasse" not in str(exc.value)
    # refus au démarrage, avec le même message ; et à l'appel, en erreur définitive, sans rien envoyer
    regl = dataclasses.replace(settings, llm_actif=True, llm_poll_s=0, llm_url=adresse, llm_autoriser_public=derogation)
    with pytest.raises(RuntimeError, match=motif):
        create_app(regl)
    with pytest.raises(RuntimeError, match=motif) as appel:
        analyse_llm.appeler_modele(regl, MESSAGES)
    assert not isinstance(appel.value, analyse_llm.ModeleInjoignable)


ADMIS = [
    ("http://127.0.0.1:18085", False, "http://127.0.0.1:18085", "locale"),
    ("http://127.0.0.1:18085/", False, "http://127.0.0.1:18085", "locale"),
    ("https://127.0.0.1", False, "https://127.0.0.1", "locale"),
    ("http://[::1]:18085", False, "http://[::1]:18085", "locale"),
    ("http://10.0.0.5:18085/v/", False, "http://10.0.0.5:18085/v", "privée"),
    ("http://172.17.0.1:18085", False, "http://172.17.0.1:18085", "privée"),           # pont Docker
    ("https://192.168.1.10", False, "https://192.168.1.10", "privée"),
    ("http://100.64.0.7:18085", False, "http://100.64.0.7:18085", "privée"),           # réseau privé d'opérateur ou de VPN
    ("http://[fd00::5]:18085", False, "http://[fd00::5]:18085", "privée"),
    ("https://93.184.216.34", True, "https://93.184.216.34", "publique"),
]


@pytest.mark.parametrize("adresse,derogation,base,portee", ADMIS)
def test_adresse_du_modele_admise(adresse, derogation, base, portee):
    d = analyse_llm.controler_url(adresse, derogation)
    assert (d.base, d.portee) == (base, portee)


def test_fonction_coupee_adresse_non_controlee(settings):
    create_app(dataclasses.replace(settings, llm_actif=False, llm_url="ftp://ailleurs"))     # rien ne sort : pas de refus


def test_adresse_publique_sur_derogation_avertit_au_demarrage(settings, caplog):
    with caplog.at_level(logging.WARNING, logger="keryx.llm"):
        create_app(dataclasses.replace(settings, llm_actif=True, llm_poll_s=0, llm_url="https://93.184.216.34",
                                       llm_autoriser_public=True))
    assert any("KERYX_LLM_AUTORISER_PUBLIC" in r.getMessage() and "93.184.216.34" in r.getMessage() for r in caplog.records)
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="keryx.llm"):
        create_app(dataclasses.replace(settings, llm_actif=True, llm_poll_s=0, llm_url="http://10.0.0.5:18085"))
    assert caplog.records == []


def test_nom_d_hote_juge_sur_toutes_ses_adresses(monkeypatch):
    resolu = {"modele.interne": ["10.0.0.5", "fd00::5"], "double.example": ["10.0.0.5", "93.184.216.34"],
              "public.example": ["93.184.216.34"], "localhost": ["127.0.0.1", "::1"], "piege.example": ["169.254.169.254"]}
    monkeypatch.setattr(analyse_llm, "_resoudre", lambda hote, port: resolu[hote])
    assert analyse_llm.controler_url("http://modele.interne:18085").portee == "privée"
    assert analyse_llm.controler_url("http://localhost:18085").portee == "locale"
    with pytest.raises(analyse_llm.AdresseModeleRefusee, match="adresse publique"):
        analyse_llm.controler_url("http://double.example:18085")              # une seule adresse publique suffit au refus
    with pytest.raises(analyse_llm.AdresseModeleRefusee, match="https obligatoire"):
        analyse_llm.controler_url("http://public.example", True)
    assert analyse_llm.controler_url("https://public.example", True).portee == "publique"
    with pytest.raises(analyse_llm.AdresseModeleRefusee, match="lien local"):
        analyse_llm.controler_url("https://piege.example", True)


def test_nom_non_resolu_demarrage_admis_puis_controle_a_chaque_appel(settings, monkeypatch, caplog, modele, temoin):
    etat = {"adresses": None}

    def resoudre(hote, port):
        if etat["adresses"] is None:
            raise OSError("nom inconnu")
        return etat["adresses"]

    monkeypatch.setattr(analyse_llm, "_resoudre", resoudre)
    regl = dataclasses.replace(settings, llm_actif=True, llm_poll_s=0, llm_url=f"http://modele.interne:{modele.port}",
                               llm_cle_api=CLE, llm_delai_s=5)
    with caplog.at_level(logging.WARNING, logger="keryx.llm"):
        create_app(regl)                                                      # le démarrage n'est pas bloqué
    assert any("ne se résout pas" in r.getMessage() for r in caplog.records)
    with pytest.raises(analyse_llm.ModeleInjoignable, match="non résolu"):   # l'analyse reste en file, rien n'est envoyé
        analyse_llm.appeler_modele(regl, MESSAGES)
    etat["adresses"] = ["93.184.216.34"]                                      # le nom se résout enfin, vers une adresse publique
    with pytest.raises(RuntimeError, match="adresse publique"):
        analyse_llm.appeler_modele(regl, MESSAGES)
    assert modele.requests == [] and temoin.requests == []


def test_travailleur_refuse_une_adresse_invalide(settings, monkeypatch, capsys):
    for k, v in {"KERYX_DATABASE_URL": settings.database_url, "KERYX_SECRET_KEY": SECRET_KEY,
                 "KERYX_ATTACHMENTS_DIR": settings.attachments_dir, "KERYX_LLM_ACTIF": "true",
                 "KERYX_LLM_URL": "http://93.184.216.34:18085"}.items():
        monkeypatch.setenv(k, v)
    create_app(settings)                                                      # crée le schéma de la base de test
    assert cli_main(["travailleur-llm", "--une-fois"]) == 2
    assert "adresse publique" in capsys.readouterr().err
    monkeypatch.setenv("KERYX_LLM_URL", "http://127.0.0.1:18085")
    assert cli_main(["travailleur-llm", "--une-fois"]) == 0                   # file vide : aucun appel


def test_etat_du_systeme_indique_ou_est_le_modele(settings, db, world):
    def etat(**kw):
        return analyse_llm.etat_reglage(dataclasses.replace(settings, **kw))

    assert etat() == "non activé"
    assert etat(llm_actif=True) == "adresse locale"
    assert etat(llm_actif=True, llm_url="https://93.184.216.34", llm_autoriser_public=True) == "adresse publique autorisée"
    assert etat(llm_actif=True, llm_url="https://93.184.216.34") == "adresse refusée"
    app = create_app(dataclasses.replace(settings, llm_actif=True, llm_poll_s=0, llm_url="http://172.17.0.1:18085"))
    assert login(app, db, "admin").get("/api/v1/admin/system").json()["modele"] == "adresse privée"
