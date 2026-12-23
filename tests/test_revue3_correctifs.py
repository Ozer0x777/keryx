"""Non-régression des correctifs de la troisième revue : cloisonnement des pièces insérées depuis l'éditeur, propositions
MITRE vues par l'Admin, favicon, classification ISI mal typée, SSO obligatoire et enrôlement local, limiteur partagé sur
SQLite, traçabilité (comptes, sauvegarde, lectures sensibles), cycle de vie des pièces, bornes de dates du journal,
réponse d'un client quand l'assigné est désactivé."""
import io
import json
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import select

import keryx.routes_oidc as routes_oidc
from keryx import attachments as att
from keryx.api import create_app
from keryx.cli import main as cli_main
from keryx.models import Attachment, AuditEntry, CustodyEvent, RateHit, User

from .conftest import ALERT_CRITICAL, ALERT_NO_MITRE, ALERT_SSH_BRUTEFORCE, PASSWORD, SECRET_KEY, ingest, login
from .test_attachments import REGISTRY, zip_bytes
from .test_enrollment import TEMP, create as create_unenrolled
from .test_oidc import CLIENT, ISSUER, FakeIdp


def png() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (30, 20), (10, 120, 200)).save(buf, format="PNG")
    return buf.getvalue()


def deposit(c, ref="ACME-1", data=None, name="capture.png", **extra):
    r = c.post(f"/api/v1/tickets/{ref}/attachments", data={**REGISTRY, **extra},
               files={"file": (name, data or png(), "application/octet-stream")})
    assert r.status_code == 201, r.text
    return r.json()


def actions(db, prefix=""):
    db.rollback()  # nouvel instantané de lecture
    return [e for e in db.scalars(select(AuditEntry).order_by(AuditEntry.seq)) if e.action.startswith(prefix)]


# ---------------------------------------------------------------- M1 : images insérées depuis l'éditeur
def test_image_d_editeur_visible_seulement_par_un_contenu_visible(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    ingest(app, world["keys"]["ACME"], alert(ALERT_CRITICAL))            # ACME-2 : un autre ticket du même client
    a, c = login(app, db, "analyst_acme"), login(app, db, "client_acme")

    def img_html(i):
        return f'<p>voir</p><img src="/api/v1/attachments/{i}/content" alt="capture">'

    def client_sees(i):
        listed = i in [x["id"] for x in c.get("/api/v1/tickets/ACME-1").json()["attachments"]]
        served = c.get(f"/api/v1/attachments/{i}/content").status_code == 200
        assert listed == served
        return served

    # Déposée depuis l'éditeur : jamais visible au dépôt, même si la case « visible » était cochée à cet instant
    img = deposit(a, embedded="true", visible_client="true")
    assert img["visible_client"] is False and not client_sees(img["id"])
    # Commentaire interne : l'image reste interne
    r = a.post("/api/v1/tickets/ACME-1/comments", json={"body_html": img_html(img["id"]), "visible_client": False})
    assert r.status_code == 201 and img["id"] in r.json()["body_html"]
    assert not client_sees(img["id"])
    # Un client qui cite l'adresse d'une pièce interne ne la rend pas visible
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": img_html(img["id"])}).status_code == 201
    assert not client_sees(img["id"])
    # Commentaire visible par le client : le serveur rend l'image visible, et le trace
    assert a.post("/api/v1/tickets/ACME-1/comments", json={"body_html": img_html(img["id"]), "visible_client": True}).status_code == 201
    assert client_sees(img["id"])
    db.rollback()
    assert "visible_client" in [e.action for e in db.scalars(select(CustodyEvent).where(CustodyEvent.attachment_id == img["id"]))]
    assert any(e["action"] == "piece_jointe_visible" and e["details"]["id"] == img["id"]
               for e in a.get("/api/v1/tickets/ACME-1").json()["events"])
    # Description (lue par le client) : même règle à l'enregistrement
    img2 = deposit(a, embedded="true")
    assert not client_sees(img2["id"])
    assert a.put("/api/v1/tickets/ACME-1/body", json={"body_html": img_html(img2["id"])}).status_code == 200
    assert client_sees(img2["id"])
    # Jamais une pièce d'un autre ticket, ni une archive, ni par un simple renvoi dans un contenu visible
    other = deposit(a, ref="ACME-2", embedded="true")
    archive = deposit(a, data=zip_bytes(), name="journaux.zip")
    both = img_html(other["id"]) + img_html(archive["id"])
    assert a.post("/api/v1/tickets/ACME-1/comments", json={"body_html": both, "visible_client": True}).status_code == 201
    db.rollback()
    assert {x.id: x.visible_client for x in db.scalars(select(Attachment).where(Attachment.id.in_([other["id"], archive["id"]])))} \
        == {other["id"]: False, archive["id"]: False}
    assert c.get(f"/api/v1/attachments/{other['id']}/content").status_code == 404
    # Un dépôt du client (image insérée dans sa réponse) reste visible par lui
    assert deposit(c, embedded="true")["visible_client"] is True


# ---------------------------------------------------------------- M2 : propositions MITRE et rôle Admin
def test_propositions_mitre_sans_contenu_de_ticket_pour_l_admin(app, db, world, alert):
    a = login(app, db, "analyst_acme")
    for i in range(3):
        payload = alert(ALERT_NO_MITRE)
        payload["id"] = f"m{i}"
        payload["agent"]["id"] = f"00{i}"
        ingest(app, world["keys"]["ACME"], payload)
        a.post(f"/api/v1/tickets/ACME-{i + 1}/mitre", json={"techniques": ["T1110"]})
    r = login(app, db, "admin").get("/api/v1/mitre/suggestions")
    assert r.json()["items"] == [{"rule_id": "100200", "rule_description": None, "technique": "T1110", "count": 3,
                                  "name": "", "tactics": []}]
    assert "Custom" not in r.text and "authentication" not in r.text      # la description de règle vient des tickets
    assert login(app, db, "manager").get("/api/v1/mitre/suggestions").json()["items"][0]["rule_description"].startswith("Custom")


# ---------------------------------------------------------------- M3 : favicon
def test_favicon_servi_et_autres_fichiers_refuses(settings, tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>Keryx</title>")
    (dist / "favicon.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"/>')
    (dist / "secret.svg").write_text("<svg/>")
    settings.web_dist = str(dist)
    c = TestClient(create_app(settings))
    r = c.get("/favicon.svg")
    assert r.status_code == 200 and r.headers["content-type"].startswith("image/svg+xml") and "<svg" in r.text
    assert r.headers["x-content-type-options"] == "nosniff"
    assert c.get("/secret.svg").status_code == 404 and c.get("/backup.zip").status_code == 404   # la règle générale tient
    assert c.get("/tickets").status_code == 200


def test_favicon_absent_404(app):
    assert TestClient(app).get("/favicon.svg").status_code == 404           # interface non construite


# ---------------------------------------------------------------- M4 : classification ISI mal typée
@pytest.mark.parametrize("body", [
    {"category": ["IEX"]}, {"category": {"a": 1}}, {"who_why": {"a": 1}}, {"what": [["unauthorized_access"]]},
    {"how": ["unauthorized_access"]}, {"how": {"x": 1}}, {"vulnerability": [{"a": 1}]}, {"asset": 5}, {"detail": ["x"]},
])
def test_classification_isi_mal_typee_422(app, db, world, alert, body):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    r = login(app, db, "analyst_acme").put("/api/v1/tickets/ACME-1/isi", json=body)
    assert r.status_code == 422, r.text


# ---------------------------------------------------------------- M5 : SSO obligatoire et enrôlement local
def test_sso_obligatoire_refuse_l_enrolement_local(settings, app, db, world, monkeypatch):
    code = create_unenrolled(app, db, world)                                # compte non Admin, pas encore enrôlé
    pending = TestClient(app)                                               # session « mot de passe » ouverte avant le passage au SSO
    assert pending.post("/api/v1/auth/login", json={"username": "nouveau", "password": TEMP}).json()["next"] == "enroll"
    monkeypatch.setattr(routes_oidc, "Discovery", FakeIdp)
    settings.oidc_providers = json.dumps([{"name": "soc", "issuer": ISSUER, "client_id": CLIENT}])
    settings.oidc_enforce = True
    enforced = create_app(settings)
    r = TestClient(enforced).post("/api/v1/auth/login", json={"username": "nouveau", "password": TEMP})
    assert r.status_code == 403 and "SSO" in r.json()["detail"] and "keryx_session" not in r.cookies
    # Une session intermédiaire déjà ouverte ne permet pas non plus d'enrôler ni d'obtenir une session complète
    c = TestClient(enforced)
    c.cookies.set("keryx_session", pending.cookies.get("keryx_session"))
    r = c.post("/api/v1/auth/enroll/start", json={"activation_code": code})
    assert r.status_code == 403 and "SSO" in r.json()["detail"]
    assert c.post("/api/v1/auth/enroll/finish", json={"code": "123456", "new_password": "un-autre-mot-de-passe"}).status_code == 401
    db.rollback()
    assert db.scalars(select(User).where(User.username == "nouveau")).one().enrolled is False
    assert any(e.details.get("etape") == "enrolement" for e in actions(db, "auth.local_login_refused"))
    # L'Admin garde son accès local de secours
    assert TestClient(enforced).post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD}).json()["next"] == "totp"


# ---------------------------------------------------------------- M6 : limiteur partagé (base) sur SQLite
def test_limiteur_en_base_ne_se_bloque_pas_lui_meme(settings, app, db, world, alert):
    code = create_unenrolled(app, db, world)
    settings.rate_limit_backend = "db"
    settings.login_user_limit = 4
    shared = create_app(settings)
    # Second facteur (la session de la requête a déjà lu en base quand le limiteur est appelé) : pas d'attente, pas de 500
    a = login(shared, db, "analyst_acme")
    assert a.get("/api/v1/me").json()["username"] == "analyst_acme"
    # Clé de sécurité, enrôlement, ingestion : mêmes appels au limiteur après une lecture
    c = TestClient(shared)
    assert c.post("/api/v1/auth/login", json={"username": "manager", "password": PASSWORD}).status_code == 200
    assert c.post("/api/v1/auth/webauthn/begin").status_code == 409        # aucune clé enregistrée
    e = TestClient(shared)
    assert e.post("/api/v1/auth/login", json={"username": "nouveau", "password": TEMP}).json()["next"] == "enroll"
    assert e.post("/api/v1/auth/enroll/start", json={"activation_code": code}).status_code == 200
    assert ingest(shared, "cle-inconnue", alert(ALERT_SSH_BRUTEFORCE)).status_code == 401
    assert ingest(shared, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).status_code == 201
    db.rollback()
    assert db.scalars(select(RateHit)).all()                                # les passages sont bien comptés en base
    # La limite s'applique toujours : 4 échecs par identifiant et par adresse. Les connexions réussies de « manager »
    # ne sont plus comptées (revue de la 0.19.0, M9).
    codes = [TestClient(shared).post("/api/v1/auth/login", json={"username": "manager", "password": "faux"}).status_code
             for _ in range(6)]
    assert codes == [401, 401, 401, 401, 429, 429]


# ---------------------------------------------------------------- M7 : traçabilité
def test_modification_du_nom_tracee_et_courriel_non_modifiable(app, db, world):
    """Le nom affiché se modifie et le changement est tracé [ancien, nouveau]. Le courriel, clé de liaison SSO, n'est
    jamais modifiable par l'API : ni changé, ni effacé, ni ajouté à un compte qui n'en a pas ; une demande refusée
    n'applique rien et ne laisse aucune trace de modification. Le même courriel renvoyé tel quel est toléré."""
    world["users"]["analyst_acme"].email = "a@acme.example"      # courriel fixé à la création du compte
    db.commit()
    adm = login(app, db, "admin")
    url = "/api/v1/admin/users/analyst_acme"
    r = adm.patch(url, json={"email": "b@acme.example", "display_name": "A. Nouveau"})
    assert r.status_code == 422 and "courriel" in r.json()["detail"] and "SSO" in r.json()["detail"]
    assert adm.patch(url, json={"email": None}).status_code == 422               # l'effacer est aussi une modification
    assert adm.patch(url, json={"email": ""}).status_code == 422
    assert adm.patch("/api/v1/admin/users/client_acme", json={"email": "c@acme.example"}).status_code == 422   # ni en ajouter un
    assert actions(db, "user.update") == []                                       # rien d'appliqué, rien de tracé
    seen = {u["username"]: u for u in adm.get("/api/v1/admin/users").json()["items"]}
    assert seen["analyst_acme"]["email"] == "a@acme.example" and seen["analyst_acme"]["display_name"] == "analyst_acme"
    assert seen["client_acme"]["email"] is None
    # Courriel identique : toléré (formulaire complet renvoyé) ; le nom change et c'est tracé.
    r = adm.patch(url, json={"email": "a@acme.example", "display_name": "A. Nouveau"})
    assert r.status_code == 200 and r.json()["email"] == "a@acme.example" and r.json()["display_name"] == "A. Nouveau"
    assert adm.patch("/api/v1/admin/users/client_acme", json={"email": None, "display_name": "C. Acme"}).status_code == 200
    assert [e.details for e in actions(db, "user.update")] == [{"display_name": ["analyst_acme", "A. Nouveau"]},
                                                              {"display_name": ["client_acme", "C. Acme"]}]


def test_lectures_sensibles_tracees(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    a = login(app, db, "analyst_acme")
    piece = deposit(a, data=zip_bytes(), name="journaux.zip")
    assert a.get("/api/v1/tickets/ACME-1/crisis").json()["active"] is False
    assert actions(db, "ticket.crisis_read") == []                           # rien à lire : pas d'entrée superflue
    assert a.get(f"/api/v1/attachments/{piece['id']}/custody").status_code == 200
    assert a.put("/api/v1/tickets/ACME-1/body", json={"body_html": "<p>v2</p>"}).status_code == 200
    assert a.get("/api/v1/tickets/ACME-1/body-history").status_code == 200
    assert a.post("/api/v1/tickets/ACME-1/crisis", json={"active": True, "reason": "exfiltration en cours"}).status_code == 200
    assert a.get("/api/v1/tickets/ACME-1/crisis").json()["active"] is True
    custody = actions(db, "attachment.custody_read")
    assert len(custody) == 1 and custody[0].object_id == piece["id"] and custody[0].tenant_id == world["tenants"]["ACME"].id
    assert [e.details for e in actions(db, "ticket.body_history")] == [{"versions": 1}]
    assert [e.object_id for e in actions(db, "ticket.crisis_read")] == ["ACME-1"]
    # L'Admin voit que ces lectures ont eu lieu, pas leur détail
    seen = {i["action"]: i["details"] for i in login(app, db, "admin").get("/api/v1/audit/entries", params={"limit": 200}).json()["items"]}
    assert seen["attachment.custody_read"] == seen["ticket.body_history"] == seen["ticket.crisis_read"] == {"masque": True}


def test_sauvegarde_et_restauration_tracees(app, db, world, alert, settings, tmp_path, monkeypatch, capsys):
    if not settings.database_url.startswith("sqlite"):
        pytest.skip("commandes de sauvegarde essayées ici sur SQLite")
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    monkeypatch.setenv("KERYX_DATABASE_URL", settings.database_url)
    monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("KERYX_ATTACHMENTS_DIR", settings.attachments_dir)
    out = str(tmp_path / "s.kxb")
    db.rollback()
    assert cli_main(["backup", out]) == 0
    assert cli_main(["restore", out, "--to", str(tmp_path / "rest")]) == 0
    made, restored = actions(db, "backup.create"), actions(db, "backup.restore")
    assert len(made) == 1 and made[0].actor.startswith("cli:") and made[0].details["fichier"] == "s.kxb"
    assert len(restored) == 1 and restored[0].details["chaine_audit_integre"] is True
    # Reprise après sinistre : pas de base sur cette machine. La restauration réussit, le dit, et ne crée pas de base vide.
    absent = tmp_path / "absente.db"
    monkeypatch.setenv("KERYX_DATABASE_URL", f"sqlite:///{absent}")
    capsys.readouterr()
    assert cli_main(["restore", out, "--to", str(tmp_path / "rest2")]) == 0
    assert "journal d'audit" in capsys.readouterr().err and not absent.exists()


# ---------------------------------------------------------------- F2 : une pièce restituée peut être détruite
def test_piece_restituee_puis_detruite(app, db, world, alert, settings):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    piece = deposit(a, data=zip_bytes(), name="journaux.zip")
    url = f"/api/v1/attachments/{piece['id']}/lifecycle"
    db.rollback()
    path = att._path(settings, db.get(Attachment, piece["id"]).storage_name, False)
    db.rollback()
    assert a.post(url, json={"lifecycle": "restitue", "reason": "remise au client"}).json()["lifecycle"] == "restitue"
    assert att.os.path.exists(path)                                          # le contenu est encore là
    assert a.post(url, json={"lifecycle": "restitue", "reason": "encore une fois"}).status_code == 409
    assert a.post(url, json={"lifecycle": "detruit", "reason": "fin de prestation"}).status_code == 403   # manager seulement
    r = m.post(url, json={"lifecycle": "detruit", "reason": "fin de prestation"})
    assert r.status_code == 200 and r.json()["lifecycle"] == "detruit"
    assert not att.os.path.exists(path)                                      # contenu supprimé du stockage
    assert m.post(url, json={"lifecycle": "detruit", "reason": "une seconde fois"}).status_code == 409
    assert m.post(url, json={"lifecycle": "restitue", "reason": "retour en arrière"}).status_code == 409
    db.rollback()
    assert [e.action for e in db.scalars(select(CustodyEvent).order_by(CustodyEvent.ts))] == ["depot", "restitue", "detruit"]


# ---------------------------------------------------------------- F5 : bornes de dates du journal d'audit
def test_bornes_de_dates_du_journal_incluent_minuit(app, db, world, monkeypatch):
    adm = login(app, db, "admin")
    for when in (datetime(2026, 11, 20, 0, 0, 0, tzinfo=timezone.utc),
                 datetime(2026, 11, 20, 23, 59, 59, 999000, tzinfo=timezone.utc)):
        with monkeypatch.context() as mp:
            mp.setattr("keryx.audit.utcnow", lambda when=when: when)
            assert TestClient(app).post("/api/v1/auth/login", json={"username": "fantome", "password": "faux"}).status_code == 401

    def found(**params):
        items = adm.get("/api/v1/audit/entries", params={"actor": "fantome", **params}).json()["items"]
        return sorted(i["ts"] for i in items)

    both = ["2026-11-20T00:00:00.000Z", "2026-11-20T23:59:59.999Z"]
    assert found(**{"from": "2026-11-20", "to": "2026-11-20"}) == both
    assert found(**{"from": "2026-11-20"}) == both and found(to="2026-11-20") == both
    assert found(**{"from": "2026-11-21"}) == [] and found(to="2026-11-19") == []


# ---------------------------------------------------------------- F7 : réponse du client et assigné
def test_reponse_client_quand_l_assigne_est_desactive(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    a, m, c = login(app, db, "analyst_acme"), login(app, db, "manager"), login(app, db, "client_acme")
    r = a.post("/api/v1/tickets/ACME-1/assign", json={"username": "analyst_acme"})
    assert r.status_code == 200 and r.json()["assignee_username"] == "analyst_acme"
    # L'équipe reçoit l'identifiant de l'assigné (le nom affiché n'est pas unique) ; le client ne le reçoit pas
    seen = m.get("/api/v1/tickets/ACME-1").json()
    assert seen["assignee_username"] == "analyst_acme" and seen["assignee_active"] is True
    assert "assignee_username" not in c.get("/api/v1/tickets/ACME-1").json()

    def replies(who):
        return [n for n in who.get("/api/v1/notifications").json()["items"] if n["kind"] == "reponse_client"]

    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>première réponse</p>"}).status_code == 201
    assert len(replies(a)) == 1 and replies(m) == []                          # assigné actif : lui seul
    assert login(app, db, "admin").patch("/api/v1/admin/users/analyst_acme", json={"active": False}).status_code == 200
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>seconde réponse</p>"}).status_code == 201
    assert len(replies(m)) == 1                                               # repli sur l'équipe du client
    assert m.get("/api/v1/tickets/ACME-1").json()["assignee_active"] is False
