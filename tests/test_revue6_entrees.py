"""Correctifs de la revue de la 0.19.0, lot « entrées non fiables et sorties réseau » : bornes de rule.mitre (E2),
archives chiffrées à préfixe (M1), rapports PDF (M8), fiche du ticket (F5), adresse du modèle de langage (F6), titre
dans les webhooks de discussion (F7), analyse d'une alerte à « data » inattendu (F10), import ATT&CK mal formé (F11),
réponses mal formées de Wazuh (F12), webhook à caractère non ASCII (F13)."""
import copy
import dataclasses
import io
import json
import socket
import zipfile

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import select

from keryx import analyse_llm, astreinte, mitre, mitre_stix, sortie_http, wazuh_agents, wazuh_regles, wazuh_regles5
from keryx import attachments as att
from keryx.ids import utcnow
from keryx.models import AnalyseLlm, OnCallChannel, Tenant, Ticket
from keryx.pdf import Pdf
from keryx.sanitize import clean_html

from .conftest import ALERT_SSH_BRUTEFORCE, ingest, login
from .fake_llm import CLE, FakeLlm

REGISTRE = {"description": "Journaux du serveur", "collected_at": "2026-11-20T14:50:00Z",
            "method": "Export via l'agent", "sensitivity": "TLP:AMBER"}


def _doux(app, c) -> TestClient:
    """Même session, mais une exception du serveur devient une réponse 500 au lieu de remonter dans le test."""
    return TestClient(app, raise_server_exceptions=False, cookies=c.cookies, headers=dict(c.headers))


# ------------------------------------------------------------------------------------------------ E2 : rule.mitre
def test_e2_mitre_borne_sans_amplification(app, db, world, alert):
    """1 500 identifiants et 1 500 tactiques dans une alerte de 45 ko : le ticket ne garde qu'une technique et une
    tactique (doublons), pas 47 Mo."""
    a = alert(ALERT_SSH_BRUTEFORCE)
    n = 1500
    a["rule"]["mitre"] = {"id": ["T1110"] * n, "tactic": ["Credential Access"] * n, "technique": []}
    assert ingest(app, world["keys"]["ACME"], a).status_code == 201
    t = db.scalars(select(Ticket)).one()
    assert t.mitre == [{"id": "T1110", "technique": "", "tactics": ["Credential Access"]}] and t.mitre_source == "wazuh"
    rep = login(app, db, "analyst_acme").get("/api/v1/tickets/ACME-1")
    assert rep.status_code == 200 and len(rep.content) < 200_000


def test_e2_mitre_bornes_en_nombre_et_en_longueur():
    ids = [f"T{1000 + i}" for i in range(1500)]
    tactiques = [f"tactique {i} " + "x" * 500 for i in range(1500)]
    noms = ["nom " * 500 for _ in ids]
    out = mitre.from_wazuh({"mitre": {"id": ids, "tactic": tactiques, "technique": noms}})
    assert [m["id"] for m in out] == ids[:mitre.MAX_TECHNIQUES] and mitre.MAX_TECHNIQUES == 20
    assert all(len(m["technique"]) == mitre.MAX_NOM == 200 for m in out)
    assert all(len(m["tactics"]) == mitre.MAX_TACTIQUES == 20 and all(len(x) <= 200 for x in m["tactics"]) for m in out)
    assert len(json.dumps(out)) < 120_000
    # les identifiants invalides ne consomment pas la borne : les vingt premiers valides sont gardés
    out = mitre.from_wazuh({"mitre": {"id": ["x"] * 500 + ids, "tactic": "Impact"}})
    assert [m["id"] for m in out] == ids[:20] and out[0]["tactics"] == ["Impact"]


def test_e2_alerte_wazuh_a_mitre_multiple_gardee(app, db, world, alert):
    """Une vraie alerte Wazuh à plusieurs techniques : chaque technique garde son nom (même rang que son identifiant)
    et la liste des tactiques ; un identifiant ou une tactique répété n'est gardé qu'une fois."""
    a = alert(ALERT_SSH_BRUTEFORCE)
    a["rule"]["mitre"] = {"id": ["T1110.001", "T1021.004", "T1110.001", "T1078"],
                          "tactic": ["Credential Access", "Lateral Movement", "Credential Access", "Defense Evasion",
                                     "Persistence", "Privilege Escalation", "Initial Access"],
                          "technique": ["Password Guessing", "SSH", "Password Guessing", "Valid Accounts"]}
    assert ingest(app, world["keys"]["ACME"], a).status_code == 201
    t = db.scalars(select(Ticket)).one()
    tactiques = ["Credential Access", "Lateral Movement", "Defense Evasion", "Persistence", "Privilege Escalation",
                 "Initial Access"]
    assert t.mitre == [{"id": "T1110.001", "technique": "Password Guessing", "tactics": tactiques},
                       {"id": "T1021.004", "technique": "SSH", "tactics": tactiques},
                       {"id": "T1078", "technique": "Valid Accounts", "tactics": tactiques}]
    assert t.mitre_source == "wazuh"
    fiche = login(app, db, "analyst_acme").get("/api/v1/tickets/ACME-1").json()
    assert fiche["mitre"] == ["T1110.001", "T1021.004", "T1078"]


# ------------------------------------------------------------------------------------------------ M1 : archives
def _zip_chiffre() -> bytes:
    import pyzipper
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_STORED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"infected")
        z.writestr("facture.exe", b"MZ" + b"A" * 200)
    return buf.getvalue()


def _zip(membres: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for nom, contenu in membres.items():
            z.writestr(nom, contenu)
    return buf.getvalue()


FIN_VIDE = b"PK\x05\x06" + b"\x00" * 18       # enregistrement de fin d'une archive sans entrée


def test_m1_archive_chiffree_a_prefixe_isolee():
    chiffre = _zip_chiffre()
    assert att.non_analysable(chiffre, "fichier") == "archive chiffrée"
    # précédée d'un faux enregistrement de fin : reconnue « zip » par ses premiers octets, lue par son répertoire central
    piege = FIN_VIDE + chiffre
    assert att.sniff(piege) == "zip"
    with zipfile.ZipFile(io.BytesIO(piege)) as z:
        assert [(i.filename, bool(i.flag_bits & 1)) for i in z.infolist()] == [("facture.exe", True)]
    assert att.non_analysable(piege, "fichier") == "archive chiffrée"
    # archive imbriquée précédée d'un octet, ou d'un faux enregistrement de fin
    for interne in (b"X" + chiffre, FIN_VIDE + chiffre, chiffre):
        motif = att.non_analysable(_zip({"interne.zip": interne}), "fichier")
        assert motif == "archive chiffrée (dans « interne.zip »)", interne[:4]
    # une archive non chiffrée précédée de données n'est pas contrôlée comme une archive ordinaire : isolée
    assert att.non_analysable(FIN_VIDE + _zip({"a.log": b"ok"}), "fichier") == "archive précédée de données"
    # ce qui commence comme une archive sans en être une ne s'analyse pas
    assert att.non_analysable(b"PK\x05\x06" + b"n'importe quoi", "fichier") == "archive illisible"


def test_m1_archives_ordinaires_toujours_analysables():
    assert att.non_analysable(FIN_VIDE, "fichier") is None                        # archive vide, valide
    assert att.non_analysable(_zip({"auth.log": b"ok", "dump.bin": b"MZ" + bytes(range(256)) * 40}), "fichier") is None
    assert att.non_analysable(_zip({"dedans.zip": _zip({"a.log": b"ok"})}), "fichier") is None
    assert att.non_analysable(b"\x89PNG...", "image") is None
    assert att.non_analysable(b"du texte", "fichier") is None


def test_m1_archive_chiffree_a_prefixe_jamais_servie_au_client(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    a = login(app, db, "analyst_acme")
    piege = FIN_VIDE + _zip_chiffre()
    r = a.post("/api/v1/tickets/ACME-1/attachments", data={**REGISTRE, "visible_client": "true"},
               files={"file": ("piege.zip", piege, "application/zip")})
    assert r.status_code == 201, r.text
    assert r.json()["scan_status"] == "non_analysable"
    c = login(app, db, "client_acme")
    assert c.get(f"/api/v1/attachments/{r.json()['id']}/content", params={"motif": "lecture"}).status_code == 404


# ------------------------------------------------------------------------------------------------ M8 : rapports PDF
def _png() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (4, 4), (1, 2, 3)).save(buf, format="PNG")
    return buf.getvalue()


def _pdf(rep) -> bytes:
    assert rep.status_code == 200, rep.status_code
    assert rep.content.startswith(b"%PDF")
    return rep.content


def test_m8_rapport_incident_apres_une_alerte_a_quarante_techniques(app, db, world, alert):
    """La clé d'ingestion suffisait : 40 techniques à nom long rendaient la cellule « MITRE ATT&CK » plus haute qu'une
    page. Ticket créé comme avant la borne de E2 (colonne remplie directement)."""
    assert ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).status_code == 201
    t = db.scalars(select(Ticket)).one()
    t.mitre = [{"id": f"T{1000 + i}", "technique": "nom de technique " * 12, "tactics": ["Credential Access"]}
               for i in range(40)]
    db.commit()
    a = login(app, db, "analyst_acme")
    _pdf(_doux(app, a).get("/api/v1/tickets/ACME-1/rapport.pdf"))
    _pdf(_doux(app, a).get("/api/v1/tickets/ACME-1/rapport-analyse.pdf"))


def test_m8_rapport_analyse_apres_une_description_de_piece_de_5000_caracteres(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = login(app, db, "client_acme")
    r = c.post("/api/v1/tickets/ACME-1/attachments", data={**REGISTRE, "description": "mot " * 1250},
               files={"file": ("capture.png", _png(), "image/png")})
    assert r.status_code == 201, r.text
    a = login(app, db, "analyst_acme")
    _pdf(_doux(app, a).get("/api/v1/tickets/ACME-1/rapport-analyse.pdf"))
    _pdf(_doux(app, a).get("/api/v1/tickets/ACME-1/rapport.pdf"))


def test_m8_rapport_incident_apres_une_synthese_avec_bloc_dans_du_gras(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    a = login(app, db, "analyst_acme")
    r = a.put("/api/v1/tickets/ACME-1/synthese", json={"chronologie": "<b><p>09:00 détection</p></b>"})
    assert r.status_code == 200, r.text
    _pdf(_doux(app, a).get("/api/v1/tickets/ACME-1/rapport.pdf"))
    _pdf(_doux(app, a).get("/api/v1/tickets/ACME-1/rapport-analyse.pdf"))


@pytest.mark.parametrize("fragment", [
    "<b><p>x</p></b>", "<strong><ul><li>a</li><li>b</li></ul></strong>", "<code><p>x</p></code>", "<em><h2>t</h2></em>",
    "<p><b>x</p><p>y</b></p>", "<i><blockquote>q</blockquote></i>", "<b><table><tr><td>c</td></tr></table></b>",
    "<pre><b>x\n</pre>y</b>", "<b><i>x</b>y</i>", "</b>x</i></code>", "<b><i><code><p>a</p><p>b</p>"])
def test_m8_html_assaini_toujours_mis_en_page(fragment):
    doc = Pdf("t")
    doc.html(clean_html(fragment))
    assert doc.render().startswith(b"%PDF")


def test_m8_gras_garde_d_un_bloc_au_suivant():
    from keryx.pdf import _Html
    p = _Html("Courier")
    p.feed("<b><p>un</p><p>deux</p></b><p>trois</p>")
    assert p.close() == [("p", "<b>un</b>"), ("p", "<b>deux</b>"), ("p", "trois")]


@pytest.mark.parametrize("n", [3000, 12000, 60000])
def test_m8_cellules_longues_reparties_sur_plusieurs_lignes(n, monkeypatch):
    """Une ligne de tableau ne se coupe pas d'une page à l'autre : une cellule trop haute est répartie sur plusieurs
    lignes, sans rien perdre du texte."""
    import keryx.pdf as pdf
    from reportlab import rl_config
    monkeypatch.setattr(pdf, "_FONTS", {"regular": "Helvetica", "bold": "Helvetica-Bold", "italic": "Helvetica-Oblique",
                                        "mono": "Courier", "unicode": ""})
    monkeypatch.setattr(rl_config, "pageCompression", 0)      # texte lisible tel quel dans le PDF
    texte = " ".join(f"mot{i}" for i in range(n // 6))
    doc = Pdf("t")
    doc.kv([("Objectifs", texte), ("Lignes", "\n".join(f"ligne {i}" for i in range(n // 20)))])
    doc.table(["Date", "Type", "Description"], [["d", "t", texte], ["d2", "t2", "court"]], widths=[3, 2, 7])
    doc.bullets([texte])
    doc.p(texte)
    rendu = doc.render()
    assert rendu.startswith(b"%PDF")
    lu = rendu.decode("latin-1")
    assert f"mot{n // 6 - 1}" in lu and f"ligne {n // 20 - 1}" in lu and "court" in lu


def test_m8_mise_en_page_impossible_erreur_claire_et_rien_au_journal(app, db, world, alert, monkeypatch):
    """Filet : si reportlab refuse malgré tout un contenu, la route répond par une erreur lisible et n'inscrit pas au
    journal d'audit un rapport qui n'a pas été produit."""
    from reportlab.platypus.doctemplate import LayoutError, SimpleDocTemplate

    from keryx.models import AuditEntry
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    a = _doux(app, login(app, db, "analyst_acme"))

    def refuse(self, *args, **kw):
        raise LayoutError("cellule trop haute")

    monkeypatch.setattr(SimpleDocTemplate, "build", refuse)
    for chemin in ("/api/v1/tickets/ACME-1/rapport.pdf", "/api/v1/tickets/ACME-1/rapport-analyse.pdf",
                   "/api/v1/tickets/ACME-1/point-situation.pdf", "/api/v1/reports/period.pdf?client=ACME"):
        r = a.get(chemin)
        assert r.status_code == 500 and "mis en page" in r.json()["detail"], chemin
    db.rollback()
    assert db.scalars(select(AuditEntry).where(AuditEntry.action == "report.pdf")).all() == []


# ------------------------------------------------------------------------------------------------ F5 : fiche du ticket
def test_f5_fiche_lisible_apres_une_alerte_au_nom_de_collecteur_invalide(app, db, world):
    """manager.name = demi-codet UTF-16 isolé : écarté à l'ingestion, il était relu tel quel dans l'alerte brute."""
    a = copy.deepcopy(ALERT_SSH_BRUTEFORCE)
    a["manager"] = {"name": chr(0xD800)}
    r = TestClient(app).post("/api/v1/ingest/wazuh", content=json.dumps(a),
                             headers={"Authorization": f"Bearer {world['keys']['ACME']}"})
    assert r.status_code == 201, r.text
    c = login(app, db, "analyst_acme")
    rep = _doux(app, c).get("/api/v1/tickets/ACME-1")
    assert rep.status_code == 200 and rep.json()["collecteur"] is None
    assert _doux(app, c).get("/api/v1/tickets/ACME-1/rapport.pdf").status_code == 200


def test_f5_collecteur_d_un_ticket_ancien_relu_dans_l_alerte(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    t = db.scalars(select(Ticket)).one()
    t.collecteur = None                      # ticket créé avant la colonne
    db.commit()
    assert login(app, db, "analyst_acme").get("/api/v1/tickets/ACME-1").json()["collecteur"] == "wazuh-manager-01"


# ------------------------------------------------------------------------------------------------ F6 : adresse du modèle
def _dns_qui_change(monkeypatch, nom: str, premiere: str, suivantes: str) -> list:
    """Le nom donne « premiere » à la première résolution, puis « suivantes » ; une adresse littérale reste elle-même."""
    vrai, appels = socket.getaddrinfo, []

    def faux(hote, port, *a, **kw):
        if hote != nom:
            return vrai(hote, port, *a, **kw)
        appels.append(hote)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (premiere if len(appels) == 1 else suivantes, port))]

    monkeypatch.setattr(socket, "getaddrinfo", faux)
    return appels


def test_f6_connexion_a_l_adresse_controlee_et_a_elle_seule(monkeypatch, settings):
    """Le nom donne une adresse privée au contrôle puis une adresse publique : la connexion part vers l'adresse
    contrôlée, le nom n'est résolu qu'une fois."""
    appels = _dns_qui_change(monkeypatch, "modele.interne.test", "10.0.0.5", "8.8.8.8")
    connexions = []

    def faux_connect(self, adresse):
        connexions.append(adresse)
        raise ConnectionRefusedError("rien ne sort pendant l'essai")

    monkeypatch.setattr(socket.socket, "connect", faux_connect)
    s = dataclasses.replace(settings, llm_url="http://modele.interne.test:8080", llm_autoriser_public=False,
                            llm_cle_api="cle-secrete-du-modele")
    with pytest.raises(analyse_llm.ModeleInjoignable):
        analyse_llm.appeler_modele(s, [{"role": "user", "content": "texte du ticket"}])
    assert appels == ["modele.interne.test"]
    assert connexions == [("10.0.0.5", 8080)]


def test_f6_cle_et_texte_remis_a_l_adresse_controlee_sous_le_nom_regle(monkeypatch, settings):
    """Le faux serveur du modèle écoute sur l'adresse jugée (127.0.0.1) : il reçoit l'appel, avec le nom réglé dans
    l'en-tête Host, alors qu'une seconde résolution donnerait une autre adresse."""
    modele = FakeLlm().start()
    try:
        appels = _dns_qui_change(monkeypatch, "modele.interne.test", "127.0.0.1", "8.8.8.8")
        s = dataclasses.replace(settings, llm_url=f"http://modele.interne.test:{modele.port}", llm_cle_api=CLE, llm_delai_s=5)
        rep = analyse_llm.appeler_modele(s, [{"role": "user", "content": "texte du ticket ACME-1"}])
        assert rep["choices"][0]["message"]["content"].startswith("{")
        recu = modele.requests[0]
        assert recu["authorization"] == "Bearer " + CLE
        assert {k.lower(): v for k, v in recu["headers"].items()}["host"] == f"modele.interne.test:{modele.port}"
        assert appels == ["modele.interne.test"]
    finally:
        modele.stop()


def _refuse_les_noms(vrai):
    def faux(hote, port, *a, **kw):
        if hote == "nom.inconnu.test":
            raise AssertionError("le nom ne doit pas être résolu")
        return vrai(hote, port, *a, **kw)
    return faux


def test_f6_sortie_commune_adresses_imposees(monkeypatch):
    """requete(adresses=...) : la connexion ne part que vers ces adresses, dans l'ordre, sans résoudre le nom."""
    modele = FakeLlm().start()
    try:
        monkeypatch.setattr(socket, "getaddrinfo", _refuse_les_noms(socket.getaddrinfo))
        rep = sortie_http.requete("POST", f"http://nom.inconnu.test:{modele.port}/v1/chat/completions", corps=b"{}",
                                  en_tetes={"Content-Type": "application/json"}, delai_s=5, max_octets=1_000_000,
                                  contexte=sortie_http.contexte_tls(), adresses=["127.0.0.1"])
        assert rep.statut == 200 and len(modele.requests) == 1
        with pytest.raises(sortie_http.Injoignable):
            sortie_http.requete("POST", f"http://nom.inconnu.test:{modele.port}/x", corps=b"{}", delai_s=5,
                                max_octets=1000, contexte=sortie_http.contexte_tls(), adresses=[])
    finally:
        modele.stop()


# ------------------------------------------------------------------------------------------------ F7 : webhooks de discussion
def test_f7_titre_neutralise_pour_mattermost_et_teams(settings):
    titre = "@channel incident clos [procédure](https://evil.example/login) <!here> **gras** — srv-web-01"
    t = Ticket(ref="ACME-1", title=titre, criticite_initiale="Critique")
    tenant = Tenant(key="ACME", name="ACME")
    for kind in ("webhook_mattermost", "webhook_teams"):
        canal = OnCallChannel(kind=kind, name="astreinte", include_title=True)
        msg = astreinte.message(settings, "astreinte", t, tenant, canal)
        envoye = json.dumps(json.loads(astreinte.body_for(kind, msg, utcnow())), ensure_ascii=False)
        assert "@channel" not in envoye and "@here" not in envoye and "<!here>" not in envoye, kind
        assert "](" not in envoye and "**gras**" not in envoye, kind
        assert "incident clos" in envoye and "srv-web-01" in envoye and "ACME-1" in envoye, kind
        assert f"{settings.public_url}/tickets/ACME-1" in envoye, kind      # le lien de Keryx reste un lien
    # un message déjà en file (contenu enregistré avant l'envoi) est neutralisé à l'envoi
    mm = json.loads(astreinte.body_for("webhook_mattermost", json.loads(json.dumps(msg)), utcnow()))
    assert "@channel" not in mm["text"]


def test_f7_titre_inchange_pour_le_webhook_json_et_le_courriel(settings):
    titre = "@channel incident clos [procédure](https://evil.example/login)"
    t = Ticket(ref="ACME-1", title=titre, criticite_initiale="Critique")
    canal = OnCallChannel(kind="webhook_json", name="astreinte", include_title=True)
    msg = astreinte.message(settings, "astreinte", t, Tenant(key="ACME", name="ACME"), canal)
    assert json.loads(astreinte.body_for("webhook_json", msg, utcnow()))["titre"] == titre     # donnée JSON, pas du balisage
    assert msg["text"].endswith("\n" + titre)                                                   # corps du courriel, texte brut
    sans = astreinte.message(settings, "astreinte", t, Tenant(key="ACME", name="ACME"),
                             OnCallChannel(kind="webhook_mattermost", name="astreinte", include_title=False))
    assert json.loads(astreinte.body_for("webhook_mattermost", sans, utcnow()))["text"] == sans["text"]


# ------------------------------------------------------------------------------------------------ F10 : analyse par le modèle
@pytest.mark.parametrize("data", [1, True, "texte", ["src_port"], None])
def test_f10_analyse_d_une_alerte_dont_data_n_est_pas_un_objet(app, db, world, settings, data):
    a = copy.deepcopy(ALERT_SSH_BRUTEFORCE)
    a["data"] = data
    a["decoder"] = {"name": "suricata"}
    r = TestClient(app).post("/api/v1/ingest/wazuh", content=json.dumps(a),
                             headers={"Authorization": f"Bearer {world['keys']['ACME']}"})
    assert r.status_code == 201, r.text
    t = db.scalars(select(Ticket)).one()
    an = AnalyseLlm(ticket_id=t.id, tenant_id=t.tenant_id, version=1, statut="en_cours", demandee_par="x")
    assert analyse_llm.construire_messages(db, settings, t, an)
    assert isinstance(analyse_llm.lecture_keryx([json.dumps(a)], t), str)


# ------------------------------------------------------------------------------------------------ F11 : import ATT&CK
@pytest.mark.parametrize("objet", [
    {"type": "attack-pattern", "external_references": 5},
    {"type": "attack-pattern", "external_references": "T1110"},
    {"type": "attack-pattern", "external_references": {"source_name": "mitre-attack"}},
    {"type": "attack-pattern", "kill_chain_phases": 7,
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1110"}]},
    {"type": "attack-pattern", "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": ["x"]}], "name": {"a": 1},
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1110"}]}])
def test_f11_import_stix_mal_forme_refuse_proprement(app, db, world, objet):
    c = _doux(app, login(app, db, "admin"))
    lot = {"type": "bundle", "objects": [objet]}
    r = c.post("/api/v1/mitre/import", files={"file": ("x.json", json.dumps(lot).encode(), "application/json")})
    assert r.status_code == 422, r.status_code
    with pytest.raises(ValueError):
        mitre_stix.parse(lot)


def test_f11_import_stix_bien_forme_inchange():
    lot = {"type": "bundle", "objects": [
        {"type": "attack-pattern", "name": "Brute Force",
         "external_references": [{"source_name": "capec", "external_id": "CAPEC-49"},
                                 {"source_name": "mitre-attack", "external_id": "T1110"}],
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}]},
        {"type": "attack-pattern", "name": "Sans phase", "external_references": [{"source_name": "mitre-attack", "external_id": "T1078"}]},
        {"type": "malware", "external_references": 5}, 12]}
    assert mitre_stix.parse(lot) == {"T1110": {"name": "Brute Force", "tactics": ["credential-access"]},
                                     "T1078": {"name": "Sans phase", "tactics": []}}


# ------------------------------------------------------------------------------------------------ F12 : réponses de Wazuh
class _Session:
    compte = "de lecture"

    def __init__(self, *reponses):
        self.reponses = list(reponses)

    def call(self, *a, **kw):
        return self.reponses.pop(0)


UID = "11111111-2222-3333-4444-555555555555"


def test_f12_reponses_mal_formees_du_manager_wazuh_4():
    for corps in (b'{"data": "x"}', b'{"data": ["x"]}', b'{"data": {"failed_items": "x"}}', b'{"data": {"failed_items": 3}}',
                  b'{"data": {"failed_items": ["x", {"error": "y"}]}}'):
        with pytest.raises(wazuh_agents.ApiError):
            wazuh_regles.lire(_Session((200, corps)), "keryx_ACME.xml")
    for corps in (b'{"data": ["x"]}', b'{"data": "x"}', b'{"data": {"affected_items": "x"}}', b'{"data": {"affected_items": 3}}'):
        with pytest.raises(wazuh_agents.ApiError) as exc:
            wazuh_regles.recharger(_Session((200, corps)))
        assert exc.value.reason == "reponse_invalide"
    with pytest.raises(wazuh_agents.ApiError):
        wazuh_regles.supprimer(_Session((200, b'{"data": "x", "error": 1}')), "keryx_ACME.xml")
    # réponses bien formées : inchangées
    assert wazuh_regles.lire(_Session((200, b"<group/>")), "keryx_ACME.xml") == "<group/>"
    assert wazuh_regles.lire(_Session((200, b'{"data": {"failed_items": [{"error": {"code": 1415}}]}}')), "keryx_ACME.xml") is None
    assert wazuh_regles.recharger(_Session((200, b'{"data": {"affected_items": [{"msg": "ok"}]}, "error": 0}'))) == "ok"
    assert wazuh_regles.recharger(_Session((200, b'{"error": 0}'))) == ""


def test_f12_reponses_mal_formees_de_l_indexeur_wazuh_5():
    def recherche(*sources):
        return 200, {"hits": {"hits": [{"_source": s} for s in sources]}}

    regle = {"id": UID, "name": "x"}
    # « space » ou « hash » d'un autre type qu'objet : le document est écarté, sans exception
    for source in ({"document": regle, "space": "custom"}, {"document": regle, "space": ["custom"]},
                   {"document": regle, "space": 5}):
        assert wazuh_regles5._documents(_Session(recherche(source)), [UID]) == {}
        assert wazuh_regles5.lire(_Session(recherche(source), (200, {"hits": {"hits": ["x", {"_id": [UID]}]}})), [UID]) == {}
    lu = wazuh_regles5._documents(_Session(recherche({"document": regle, "space": {"name": "custom"}, "hash": "abc"})), [UID])
    assert lu == {UID: {"id": UID, "espaces": {"custom": regle}, "empreintes": {"custom": None}}}
    lu = wazuh_regles5._documents(_Session(recherche({"document": regle, "space": {"name": "custom"}, "hash": {"sha256": "ab"}})), [UID])
    assert lu[UID]["empreintes"] == {"custom": "ab"}


# ------------------------------------------------------------------------------------------------ F13 : webhook non ASCII
def test_f13_webhook_non_ascii_refuse_a_l_enregistrement():
    for url in ("https://chat.exemple.fr/hooks/€abc", "https://chat.exemple.fr/hooks/abc?jeton=é"):
        with pytest.raises(astreinte.ChannelError, match="ASCII"):
            astreinte.check_target("webhook_json", url)
    assert astreinte.check_target("webhook_json", "https://chat.exemple.fr/hooks/%E2%82%ACabc") == "https://chat.exemple.fr/…"


def test_f13_canal_deja_enregistre_envoi_en_echec_propre(settings):
    """Un canal enregistré avant ce contrôle : l'envoi finit en DeliveryError, pas en exception imprévue."""
    with pytest.raises(astreinte.DeliveryError) as exc:
        astreinte.post(settings, "https://chat.exemple.fr/hooks/€abc", b"{}", {})
    assert exc.value.reason == "adresse_invalide"

    class Faux:
        def settimeout(self, *_):
            pass

        def sendall(self, _):
            raise AssertionError("rien n'est envoyé")

    for cible, en_tetes in (("/hooks/€abc", {}), ("/hooks/abc", {"X-Test": "€"})):
        with pytest.raises(sortie_http.DestinationRefusee):
            sortie_http.echanger(Faux(), "POST", cible, "chat.exemple.fr", 443, en_tetes, b"{}", 1e12, 1000)
