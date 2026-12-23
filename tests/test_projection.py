"""Projection client (ADR-0027, étape 1) : une seule définition de ce que voit le client.

Preuve : une base qui ne contient que la projection d'un client (ce que recevra son portail) rend au rôle Client
exactement les mêmes réponses de l'API que la base complète du mode tout-en-un, et ne contient aucune donnée interne
ni rien d'un autre client. [PDIS IV.3.8.g, IV.3.13.b, e ; IV.2.3.l]
"""
import dataclasses
import io
import zipfile

from sqlalchemy import inspect, select, text

from keryx import projection
from keryx.api import create_app
from keryx.db import make_engine, make_session_factory
from keryx.ids import utcnow
from keryx.models import Attachment, Tenant, User, WazuhAgent, WazuhAgentEvent

from .conftest import ALERT_SSH_BRUTEFORCE, ingest, login, session_de_test

REG = {"description": "capture fournie", "collected_at": "2026-11-20T10:00:00Z", "method": "copie depuis le poste",
       "sensitivity": "TLP:AMBER"}
INTERNE = "SECRET-INTERNE-7Q"


def zip_bytes(name="note.txt", content=b"contenu de test"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, content)
    return buf.getvalue()


def peupler(app, db, world, alert):
    """Un ticket ACME riche en données internes et visibles, un ticket DELTA."""
    brut = alert(ALERT_SSH_BRUTEFORCE)
    brut["data"]["marqueur_brut"] = "BRUT-INTERNE-42"
    assert ingest(app, world["keys"]["ACME"], brut).status_code in (200, 201)
    autre = alert(ALERT_SSH_BRUTEFORCE)
    autre["rule"]["description"] = "DELTA-SEULEMENT incident"
    ingest(app, world["keys"]["DELTA"], autre)
    a = login(app, db, "analyst_acme")
    assert a.post("/api/v1/tickets/ACME-1/comments", json={"body_html": f"<p>{INTERNE} commentaire</p>",
                                                           "visible_client": False}).status_code in (200, 201)
    assert a.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Nous analysons.</p>",
                                                           "visible_client": True}).status_code in (200, 201)
    r = a.post("/api/v1/tickets/ACME-1/assign", json={"username": "analyst_acme"})
    assert r.status_code == 200, r.text
    r = a.put("/api/v1/tickets/ACME-1/pris/comprehension", json={"comptes_compromis": f"{INTERNE} compte"})
    assert r.status_code == 200, r.text
    r = a.put("/api/v1/tickets/ACME-1/synthese", json={"chronologie": f"{INTERNE} chronologie"})
    assert r.status_code == 200, r.text
    a.put("/api/v1/tickets/ACME-1/vue-client", json={"titre_client": "Tentatives de connexion",
                                                     "resume_client": "Des essais de mots de passe ont lieu."})
    a.post("/api/v1/tickets/ACME-1/actions-client", json={"libelle": "Vérifier le compte root"})
    a.post("/api/v1/tickets/ACME-1/mesures", json={"type": "endiguement", "libelle": "Bloquer l'adresse source"})
    r = a.post("/api/v1/tickets/ACME-1/attachments", data={**REG, "visible_client": "true"},
               files={"file": ("rapport.zip", zip_bytes(), "application/zip")})
    assert r.status_code == 201, r.text
    r = a.post("/api/v1/tickets/ACME-1/attachments", data={**REG, "description": f"{INTERNE} pièce"},
               files={"file": ("interne.zip", zip_bytes("i.txt", INTERNE.encode()), "application/zip")})
    assert r.status_code == 201, r.text
    c = login(app, db, "client_acme")
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Merci, nous regardons.</p>"}).status_code in (200, 201)
    assert c.post("/api/v1/tickets/ACME-1/etat-client", json={"etat": "en_cours"}).status_code == 200
    acme = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    acme.wazuh_api_url, acme.wazuh_api_user, acme.wazuh_api_password = "https://wazuh.interne:55000", "x", "y"
    acme.wazuh_manager_version, acme.wazuh_agents_polled_at = "4.12.0", utcnow()
    db.add(WazuhAgent(tenant_id=acme.id, agent_id="003", name="srv-web-01", ip="10.20.1.15", os_name="Debian",
                      version="4.12.0", status="active", groups=["web"], node="noeud-interne-1"))
    db.add(WazuhAgentEvent(tenant_id=acme.id, agent_id="003", status="active", previous=None,
                           source="https://wazuh.interne:55000"))
    db.commit()
    return acme


def portail(tmp_path, settings, app, db, tenant):
    """Base et application d'un portail alimentées par la seule projection du client (copie directe, sans réseau)."""
    url = f"sqlite:///{tmp_path}/portail.db"
    s = dataclasses.replace(settings, database_url=url, mode="portail", portail_client=tenant.key,
                            attachments_dir=str(tmp_path / "pj-portail"))
    papp = create_app(s)
    pdb = session_de_test(make_session_factory(make_engine(url, immediate=False)))
    copies = []
    for kind, oid, data in projection.objets(db, tenant):
        projection.appliquer(pdb, kind, oid, data)
        if kind == "piece":
            a = db.get(Attachment, oid)
            if projection.contenu_projete(a):
                copies.append((oid, projection.lire_contenu(settings, a)))
    for oid, data in copies:
        projection.poser_contenu(pdb, s, oid, data)
    comptes = [u.id for u in projection.comptes_du_client(db, tenant.id)]
    projection.rattacher_comptes(pdb, tenant.id, comptes)
    # Secrets du compte de test : sur un vrai portail, le client les crée lui-même à l'activation (étape 8).
    for uid in comptes:
        src, dst = db.get(User, uid), pdb.get(User, uid)
        dst.password_hash, dst.totp_secret, dst.active, dst.enrolled = src.password_hash, src.totp_secret, True, True
    pdb.commit()
    return papp, pdb


SANS_HORLOGE = {"generated_at", "csrf_token"}     # horloge de génération, jeton propre à chaque session


def comparable(x):
    if isinstance(x, dict):
        return {k: comparable(v) for k, v in x.items() if k not in SANS_HORLOGE}
    if isinstance(x, list):
        return [comparable(v) for v in x]
    return x


def test_le_portail_rend_au_client_exactement_ce_que_rend_le_tout_en_un(tmp_path, app, db, world, alert, settings):
    acme = peupler(app, db, world, alert)
    papp, pdb = portail(tmp_path, settings, app, db, acme)
    tout_en_un, portail_ = login(app, db, "client_acme"), login(papp, pdb, "client_acme")
    piece = next(p for p in tout_en_un.get("/api/v1/tickets/ACME-1").json()["attachments"])
    chemins = ["/api/v1/tickets", "/api/v1/tickets?q=root", "/api/v1/tickets?q=ip:185.220.101.4",
               "/api/v1/tickets/ACME-1", "/api/v1/tickets/ACME-1?complet=true", "/api/v1/client/accueil",
               "/api/v1/parc", "/api/v1/reports/period?client=ACME", "/api/v1/notifications",
               f"/api/v1/attachments/{piece['id']}/timestamps", "/api/v1/me"]
    for chemin in chemins:
        r1, r2 = tout_en_un.get(chemin), portail_.get(chemin)
        assert r1.status_code == r2.status_code == 200, (chemin, r1.text, r2.text)
        assert comparable(r1.json()) == comparable(r2.json()), chemin
    # Le contenu d'une pièce visible est identique (empreinte contrôlée à l'arrivée).
    motif = {"motif": "lecture du rapport"}
    c1 = tout_en_un.get(f"/api/v1/attachments/{piece['id']}/content", params=motif)
    c2 = portail_.get(f"/api/v1/attachments/{piece['id']}/content", params=motif)
    assert c1.status_code == c2.status_code == 200 and c1.content == c2.content
    # Une action du client se comporte de même.
    action = tout_en_un.get("/api/v1/tickets/ACME-1").json()["actions_client"][0]["id"]
    for cl in (tout_en_un, portail_):
        r = cl.patch(f"/api/v1/tickets/ACME-1/actions-client/{action}", json={"etat": "faite"})
        assert r.status_code == 200 and r.json()["actions_client"][0]["etat"] == "faite"


def test_la_base_du_portail_ne_contient_aucune_donnee_interne(tmp_path, app, db, world, alert, settings):
    acme = peupler(app, db, world, alert)
    _papp, pdb = portail(tmp_path, settings, app, db, acme)
    contenu = []
    for table in inspect(pdb.bind).get_table_names():
        for row in pdb.execute(text(f'SELECT * FROM "{table}"')):
            contenu.append(" ".join(str(v) for v in row))
    tout = "\n".join(contenu)
    for interdit in (INTERNE, "BRUT-INTERNE-42", "DELTA", "wazuh.interne", "noeud-interne-1", "Transports Delta"):
        assert interdit not in tout, interdit
    assert pdb.execute(text("SELECT count(*) FROM raw_alerts")).scalar() == 0
    assert pdb.execute(text("SELECT count(*) FROM audit_log")).scalar() == 0
    # Aucun secret de compte : seul le compte de test reçoit ici ses secrets (copiés par le test lui-même).
    for u in pdb.scalars(select(User).where(User.username != "client_acme")):
        assert u.password_hash == projection.INUTILISABLE and u.totp_secret == "" and not u.active
    # Le contenu d'une pièce interne n'est pas copié ; celui d'une pièce visible l'est.
    stockees = {a.filename: a.storage_name for a in pdb.scalars(select(Attachment))}
    assert "interne.zip" not in stockees and stockees["rapport.zip"]


def test_la_projection_n_accepte_que_ses_colonnes(db, world):
    acme = world["tenants"]["ACME"]
    kind, oid, data = next(projection.objets(db, acme))
    assert kind == "client"
    import pytest
    with pytest.raises(ValueError):
        projection.appliquer(db, "client", oid, {**data, "wazuh_indexer_password": "x", "contact_emails": ["a@b"]})
    with pytest.raises(ValueError):
        projection.appliquer(db, "client", "autre-id", data)


def test_l_api_et_la_projection_filtrent_par_la_meme_fonction():
    """Les filtres de visibilité de l'API viennent de keryx/projection.py (aucune condition recopiée ailleurs)."""
    import pathlib
    racine = pathlib.Path(__file__).resolve().parents[1] / "keryx"
    for f in racine.glob("*.py"):
        if f.name != "projection.py":
            assert "visible_client.is_(True)" not in f.read_text(), f.name
