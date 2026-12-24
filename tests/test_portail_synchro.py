"""Portail séparé par client (ADR-0027 étapes 6 à 8, ADR-0037) : synchronisation console vers portail, rapatriement
des saisies, comptes activés sur le portail, audit et disponibilité du portail.
[PDIS IV.3.8.b, c, d, g ; IV.3.9.c, d ; IV.3.13.a, b, c, e ; IV.2.3.g, l ; IV.5.1.e, g ; ANSSI-PA-022 R57]"""
import base64
import dataclasses
import io
import os
import socket
import threading
import time
import zipfile
from datetime import timedelta

import httpx
import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from keryx import audit, pki, projection, synchro
from keryx.api import create_app
from keryx.db import make_engine, make_session_factory
from keryx.models import (
    Attachment,
    AuditPortail,
    Comment,
    InboxItem,
    Notification,
    Portail,
    Saisie,
    SyncRecu,
    SyncVersion,
    Tenant,
    Ticket,
    TicketEvent,
    User,
)
from keryx.synchro_portail import create_sync_app

from .conftest import ALERT_SSH_BRUTEFORCE, PASSWORD, _pg_database, ingest, login, session_de_test

REG = {"description": "journal du pare-feu", "collected_at": "2026-11-20T10:00:00Z", "method": "export de l'équipement"}


def zip_bytes(name="journal.txt", content=b"lignes de journal"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, content)
    return buf.getvalue()


def _base_portail(tmp_path, nom):
    """Base du portail, du même moteur que celle de la console : PostgreSQL quand la suite tourne sur PostgreSQL (kit
    du portail, ADR-0038), SQLite sinon. Rend l'URL et la fonction qui supprime la base (ou None)."""
    if os.environ.get("KERYX_TEST_PG_URL"):
        return _pg_database()
    return f"sqlite:///{tmp_path}/{nom}.db", None


class Banc:
    """Une console (base du test) et le portail du client ACME (sa propre base, ses propres pièces)."""

    def __init__(self, tmp_path, settings, db, world, url):
        self.db, self.world = db, world
        self.cs = dataclasses.replace(settings, mode="console", sync_interval_s=0)
        self.console = create_app(self.cs)
        self.ps = dataclasses.replace(settings, database_url=url, mode="portail", portail_client="ACME",
                                      attachments_dir=str(tmp_path / "pj-portail"))
        self.portail = create_app(self.ps)
        self.pdb = session_de_test(make_session_factory(make_engine(url, immediate=False)))
        self.sync = create_sync_app(self.portail.state.settings, SessionLocal=self.portail.state.SessionLocal)
        self.cle_audit = audit.cle_scellement(settings.secret_key)
        acme = world["tenants"]["ACME"]
        p = Portail(tenant_id=acme.id, url="https://10.30.0.11:8443", adresse="https://acme.portail.exemple.fr")
        db.add(p)
        db.flush()
        p.cle_audit = self.console.state.box.encrypt(base64.b64encode(self.cle_audit).decode(), f"portail_audit:{p.id}")
        db.commit()
        self.portail_id = p.id
        self.panne = False

    def remplacer_portail(self, url):
        """Le portail est perdu et réinstallé sur une base neuve (même client, même autorité)."""
        self.pdb.close()
        self.ps = dataclasses.replace(self.ps, database_url=url)
        self.portail = create_app(self.ps)
        self.pdb = session_de_test(make_session_factory(make_engine(url, immediate=False)))
        self.sync = create_sync_app(self.portail.state.settings, SessionLocal=self.portail.state.SessionLocal)

    def ouvrir(self, _p):
        if self.panne:
            raise httpx.ConnectError("portail injoignable")
        return TestClient(self.sync, base_url="https://10.30.0.11:8443")

    def cycle(self, complet=None):
        r = synchro.synchroniser(self.console, self.console.state.SessionLocal, self.console.state.settings,
                                 self.console.state.box, self.portail_id, ouvrir=self.ouvrir, complet=complet)
        self.db.rollback()          # nouvelle lecture (les sessions du test gardent sinon leur instantané)
        self.pdb.rollback()
        return r

    def activer(self, username="client_acme", admin=None):
        """Le client active son compte sur le portail : code d'activation (mot de passe temporaire), TOTP, mot de passe."""
        admin = admin or login(self.console, self.db, "admin")
        r = admin.post(f"/api/v1/admin/users/{username}/reset-2fa")
        assert r.status_code == 200, r.text
        code = r.json()["enrollment_code"]
        assert self.cycle()["ok"]
        c = TestClient(self.portail)
        r = c.post("/api/v1/auth/login", json={"username": username, "password": code})
        assert r.status_code == 200 and r.json()["next"] == "enroll", r.text
        secret = c.post("/api/v1/auth/enroll/start", json={"activation_code": code}).json()["totp_secret"]
        r = c.post("/api/v1/auth/enroll/finish", json={"code": pyotp.TOTP(secret).now(), "new_password": PASSWORD + "-portail"})
        assert r.status_code == 200, r.text
        c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
        return c


@pytest.fixture
def banc(tmp_path, settings, db, world):
    url, supprimer = _base_portail(tmp_path, "portail")
    b = Banc(tmp_path, settings, db, world, url)
    yield b
    b.pdb.close()
    if supprimer:
        import gc
        gc.collect()  # libère les moteurs avant de supprimer la base
        supprimer()


def test_premier_cycle_copie_la_projection_du_seul_client(banc, alert):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    ingest(banc.console, banc.world["keys"]["DELTA"], alert(ALERT_SSH_BRUTEFORCE))
    a = login(banc.console, banc.db, "analyst_acme")
    a.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>note INTERNE-99</p>", "visible_client": False})
    a.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Nous analysons.</p>", "visible_client": True})
    r = banc.cycle()
    assert r["ok"] and r["envoyes"] > 0, r
    tickets = banc.pdb.scalars(select(Ticket)).all()
    assert [t.ref for t in tickets] == ["ACME-1"]
    corps = [c.body_html for c in banc.pdb.scalars(select(Comment))]
    assert corps == ["<p>Nous analysons.</p>"]
    assert banc.pdb.scalar(text("SELECT count(*) FROM raw_alerts")) == 0
    assert {t.key for t in banc.pdb.scalars(select(Tenant))} == {"ACME"}
    # Un deuxième cycle sans changement n'envoie rien ; un changement n'envoie que lui.
    assert banc.cycle()["envoyes"] == 0
    a.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Suite.</p>", "visible_client": True})
    r = banc.cycle(complet=False)
    assert r["ok"] and 1 <= r["envoyes"] <= 4, r


def test_compte_client_active_sur_le_portail_sans_secret_dans_la_console(banc):
    c = banc.activer()
    assert c.get("/api/v1/me").json()["role"] == "client"
    u = banc.db.scalars(select(User).where(User.username == "client_acme")).one()
    pu = banc.pdb.get(User, u.id)
    assert pu.enrolled and pu.password_hash != projection.INUTILISABLE and pu.totp_secret
    # Ni le mot de passe ni le second facteur du client n'existent dans la console (décision 2).
    assert u.totp_secret == "" and not u.enrolled
    # L'Admin de la console voit le compte activé (copie du journal du portail).
    admin = login(banc.console, banc.db, "admin")
    assert banc.cycle()["ok"]
    vue = next(x for x in admin.get("/api/v1/admin/users").json()["items"] if x["username"] == "client_acme")
    assert vue["enrolled"] and vue["portail"]
    # Désactivation dans la console : le portail ferme ses sessions.
    assert admin.patch("/api/v1/admin/users/client_acme", json={"active": False}).status_code == 200
    assert banc.cycle()["ok"]
    assert c.get("/api/v1/me").status_code == 401


def test_creation_d_un_compte_client_en_console_sans_mot_de_passe(banc):
    admin = login(banc.console, banc.db, "admin")
    r = admin.post("/api/v1/admin/users", json={"username": "nouveau_client", "display_name": "Nouveau", "role": "client",
                                                "clients": ["ACME"], "password": "un-mot-de-passe-temporaire-long"})
    assert r.status_code == 201, r.text
    u = banc.db.scalars(select(User).where(User.username == "nouveau_client")).one()
    assert u.password_hash == projection.INUTILISABLE and u.activation_gen == 1
    assert banc.cycle()["ok"]
    pu = banc.pdb.get(User, u.id)
    assert pu is not None and pu.active and not pu.enrolled
    r = TestClient(banc.portail).post("/api/v1/auth/login", json={"username": "nouveau_client",
                                                                 "password": r.json()["enrollment_code"]})
    assert r.status_code == 200 and r.json()["next"] == "enroll"
    # Un mauvais code reçoit la réponse d'un mauvais mot de passe.
    assert TestClient(banc.portail).post("/api/v1/auth/login", json={
        "username": "nouveau_client", "password": "x" * 16}).status_code == 401


def test_saisies_du_client_rapatriees_et_rejouees_dans_la_console(banc, alert):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    a = login(banc.console, banc.db, "analyst_acme")
    a.post("/api/v1/tickets/ACME-1/assign", json={"username": "analyst_acme"})
    a.post("/api/v1/tickets/ACME-1/actions-client", json={"libelle": "Changer le mot de passe root"})
    a.post("/api/v1/tickets/ACME-1/mesures", json={"type": "endiguement", "libelle": "Couper le SSH depuis Internet"})
    c = banc.activer()
    fiche = c.get("/api/v1/tickets/ACME-1").json()
    action, mesure = fiche["actions_client"][0]["id"], fiche["mesures"][0]["id"]
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Vu, nous agissons.</p>"}).status_code == 201
    assert c.post("/api/v1/tickets/ACME-1/etat-client", json={"etat": "en_cours"}).status_code == 200
    assert c.patch(f"/api/v1/tickets/ACME-1/actions-client/{action}", json={"etat": "faite"}).status_code == 200
    assert c.patch(f"/api/v1/tickets/ACME-1/mesures/{mesure}", json={"etat": "acceptee"}).status_code == 200
    contenu = zip_bytes()
    r = c.post("/api/v1/tickets/ACME-1/attachments", data=REG, files={"file": ("journal.zip", contenu, "application/zip")})
    assert r.status_code == 201, r.text
    # Le client voit tout de suite ce qu'il a saisi ; rien n'est encore dans la console.
    assert any("nous agissons" in x["body_html"] for x in c.get("/api/v1/tickets/ACME-1").json()["comments"])
    assert banc.pdb.scalar(select(text("count(*)")).select_from(Saisie).where(Saisie.etat == "en_attente")) == 5
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 5, r
    assert r["differes"] == 0, r
    t = banc.db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    assert t.etat_client == "en_cours"
    client = banc.db.scalars(select(User).where(User.username == "client_acme")).one()
    commentaires = banc.db.scalars(select(Comment).where(Comment.ticket_id == t.id, Comment.author_id == client.id)).all()
    assert [x.body_html for x in commentaires] == ["<p>Vu, nous agissons.</p>"] and commentaires[0].visible_client
    piece = banc.db.scalars(select(Attachment).where(Attachment.ticket_id == t.id)).one()
    assert piece.uploaded_by == client.id and piece.visible_client and piece.storage_name
    actions = {e.action for e in banc.db.scalars(select(TicketEvent).where(TicketEvent.ticket_id == t.id))}
    assert {"etat_client", "action_client_maj", "mesure_acceptee", "piece_jointe"} <= actions
    analyste = banc.db.scalars(select(User).where(User.username == "analyst_acme")).one()
    assert banc.db.scalars(select(InboxItem).where(InboxItem.user_id == analyste.id, InboxItem.kind == "reponse_client")).first()
    # Sur le portail : les objets provisoires sont remplacés par ceux de la console, sans doublon.
    fiche = c.get("/api/v1/tickets/ACME-1").json()
    assert sum("nous agissons" in x["body_html"] for x in fiche["comments"]) == 1
    assert fiche["actions_client"][0]["etat"] == "faite" and fiche["mesures"][0]["etat"] == "acceptee"
    assert all(s.etat == "appliquee" and s.params == {} for s in banc.pdb.scalars(select(Saisie)))
    # Le dépôt n'est plus stocké sur le portail une fois rapatrié (R57) ; son registre reste visible du client.
    pp = banc.pdb.get(Attachment, piece.id)
    assert pp is not None and pp.storage_name is None and pp.sha256 == piece.sha256
    assert c.get(f"/api/v1/attachments/{piece.id}/content", params={"motif": "relire"}).status_code == 410


def test_saisie_refusee_par_la_console(banc, alert):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = banc.activer()
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Encore une remarque.</p>"}).status_code == 201
    # Entre-temps, l'équipe clôt le ticket dans la console : le commentaire n'y est plus accepté.
    t = banc.db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    t.status = "faux_positif"
    banc.db.commit()
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 1
    fiche = c.get("/api/v1/tickets/ACME-1").json()
    assert not any("Encore une remarque" in x["body_html"] for x in fiche["comments"])
    assert any(e["action"] == "saisie_refusee" for e in fiche["events"])
    assert banc.pdb.scalars(select(Saisie)).one().etat == "refusee"


def test_un_objet_rejoue_ou_en_retard_est_ignore(banc, alert):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    assert banc.cycle()["ok"]
    t = banc.db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    ancien = {"type": "ticket", "id": t.id, "version": 1,
              "data": {**dict(projection._ticket(banc.db, t, banc.db.get(Tenant, t.tenant_id))), "status": "nouveau"}}
    a = login(banc.console, banc.db, "analyst_acme")
    assert a.post("/api/v1/tickets/ACME-1/status", json={"status": "en_evaluation"}).status_code == 200
    assert banc.cycle()["ok"]
    assert banc.pdb.get(Ticket, t.id).status == "en_evaluation"
    with TestClient(banc.sync) as s:
        r = s.post("/sync/v1/objets", json={"objets": [ancien]})
    assert r.status_code == 200 and r.json()["ignores"] == [f"ticket:{t.id}"]
    banc.pdb.expire_all()
    assert banc.pdb.get(Ticket, t.id).status == "en_evaluation"


def test_le_portail_refuse_les_objets_d_un_autre_client(banc, alert):
    ingest(banc.console, banc.world["keys"]["DELTA"], alert(ALERT_SSH_BRUTEFORCE))
    delta = banc.world["tenants"]["DELTA"]
    objets = [{"type": k, "id": i, "version": 1, "data": d} for k, i, d in projection.objets(banc.db, delta)]
    with TestClient(banc.sync) as s:
        r = s.post("/sync/v1/objets", json={"objets": objets})
    assert r.status_code == 409
    assert banc.pdb.scalar(text("SELECT count(*) FROM tickets")) == 0


def test_objet_differe_tant_qu_une_saisie_attend(banc, alert):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = banc.activer()
    assert c.post("/api/v1/tickets/ACME-1/etat-client", json={"etat": "pris_en_compte"}).status_code == 200
    t = banc.db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    lot = {"objets": [{"type": "ticket", "id": t.id, "version": 99, "data": projection._ticket(
        banc.db, t, banc.db.get(Tenant, t.tenant_id))}]}
    with TestClient(banc.sync) as s:
        r = s.post("/sync/v1/objets", json=lot)
    assert r.json()["differes"] == [f"ticket:{t.id}"]
    assert banc.pdb.get(Ticket, t.id).etat_client == "pris_en_compte"      # la saisie du client n'est pas écrasée
    assert banc.cycle()["ok"]
    banc.db.refresh(t)
    assert t.etat_client == "pris_en_compte" and banc.pdb.get(Ticket, t.id).etat_client == "pris_en_compte"


def test_notification_au_client_apres_l_accuse_du_portail(banc, alert):
    acme = banc.db.get(Tenant, banc.world["tenants"]["ACME"].id)
    acme.contact_emails = ["rssi@acme.example"]
    banc.db.commit()
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    n = banc.db.scalars(select(Notification).where(Notification.recipient == "rssi@acme.example")).one()
    assert n.status == "attente_portail" and n.portail == "attente"
    assert "acme.portail.exemple.fr" in n.content                     # lien vers le portail du client
    assert banc.cycle()["ok"]
    banc.db.refresh(n)
    assert n.status != "attente_portail" and n.portail == "recu"


def test_notification_partie_au_bout_de_deux_minutes_si_le_portail_ne_repond_pas(banc, alert):
    acme = banc.db.get(Tenant, banc.world["tenants"]["ACME"].id)
    acme.contact_emails = ["rssi@acme.example"]
    banc.db.commit()
    banc.panne = True
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    assert not banc.cycle()["ok"]
    n = banc.db.scalars(select(Notification).where(Notification.recipient == "rssi@acme.example")).one()
    assert n.status == "attente_portail"
    n.ts = n.ts - timedelta(minutes=3)
    banc.db.commit()
    assert not banc.cycle()["ok"]
    banc.db.refresh(n)
    assert n.status != "attente_portail" and n.portail == "retard"
    p = banc.db.get(Portail, banc.portail_id)
    assert p.derniere_erreur and "ConnectError" in p.derniere_erreur
    # Disponibilité vue par la console : deux essais, aucune réussite ; puis une réussite.
    banc.panne = False
    assert banc.cycle()["ok"]
    d = synchro.disponibilite(banc.db, p.tenant_id, synchro.utcnow() - timedelta(hours=2), synchro.utcnow() + timedelta(hours=1))
    assert d["essais"] == 3 and d["reussites"] == 1


def test_journal_du_portail_rapatrie_et_verifie(banc):
    c = banc.activer()
    c.get("/api/v1/tickets")
    assert banc.cycle()["ok"]
    rows = banc.db.scalars(select(AuditPortail).order_by(AuditPortail.seq)).all()
    assert rows and all(r.verifie for r in rows)
    assert {"auth.enroll_done", "auth.login_success"} <= {r.action for r in rows}
    # Une entrée modifiée sur le portail avant sa copie : la rupture est détectée et la copie s'arrête.
    c.get("/api/v1/tickets")
    dernier = banc.pdb.scalars(select(audit.AuditEntry).order_by(audit.AuditEntry.seq.desc()).limit(1)).one()
    dernier.details = {"count": 999}
    banc.pdb.commit()
    banc.cycle()
    p = banc.db.get(Portail, banc.portail_id)
    assert p.audit_rompu_seq == dernier.seq


def test_l_admin_declare_et_suit_les_portails(banc, app, db, world):
    admin = login(banc.console, banc.db, "admin")
    r = admin.get("/api/v1/admin/portails")
    assert r.status_code == 200 and r.json()["items"][0]["client"] == "ACME"
    assert admin.post("/api/v1/admin/portails", json={"client": "DELTA", "url": "http://x.example:8443",
                                                      "adresse": "https://delta.exemple.fr"}).status_code == 422
    r = admin.post("/api/v1/admin/portails", json={"client": "DELTA", "url": "https://10.30.0.12:8443",
                                                   "adresse": "https://delta.exemple.fr"})
    assert r.status_code == 201 and r.json()["nom_certificat"] == "delta.portail.keryx"
    # Hors du mode console, rien ne se déclare.
    assert login(app, db, "admin").post("/api/v1/admin/portails", json={
        "client": "DELTA", "url": "https://10.30.0.12:8443", "adresse": "https://delta.exemple.fr"}).status_code == 409


def test_destruction_d_un_client_retire_aussi_le_suivi_de_son_portail(banc, alert):
    from keryx import restitution
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    assert banc.cycle()["ok"]
    acme = banc.db.get(Tenant, banc.world["tenants"]["ACME"].id)
    restitution.destroy_client(banc.db, banc.cs, acme, "admin", dry_run=False, sans_export=True)
    banc.db.commit()
    for table in ("portails", "sync_versions", "audit_portails", "portail_mesures"):
        assert banc.db.scalar(text(f"SELECT count(*) FROM {table}")) == 0, table


# ---------------------------------------------------------------------------------------------- TLS mutuel réel
def _port_libre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def tls(tmp_path, settings):
    import uvicorn
    d = str(tmp_path / "pki")
    pki.creer_autorite(d)
    console = pki.emettre_console(d)
    acme = pki.emettre_portail(d, "ACME")
    delta = pki.emettre_portail(d, "DELTA")
    url, supprimer = _base_portail(tmp_path, "p")
    ps = dataclasses.replace(settings, database_url=url, mode="portail", portail_client="ACME")
    papp = create_app(ps)
    sync = create_sync_app(papp.state.settings, SessionLocal=papp.state.SessionLocal)
    port = _port_libre()
    cfg = uvicorn.Config(sync, host="127.0.0.1", port=port, log_level="error")
    cfg.load()
    cfg.ssl = pki.contexte_portail(f"{d}/autorite.pem", *acme)
    server = uvicorn.Server(cfg)
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield {"dir": d, "port": port, "console": console, "acme": acme, "delta": delta}
    server.should_exit = True
    th.join(5)
    if supprimer:
        import gc
        gc.collect()
        supprimer()


def _get(ctx, port, nom):
    with httpx.Client(verify=ctx, trust_env=False) as h:
        return h.get(f"https://127.0.0.1:{port}/sync/v1/etat", extensions={"sni_hostname": nom})


def test_tls_mutuel_la_console_joint_le_portail_attendu(tls):
    ctx = pki.contexte_console(f"{tls['dir']}/autorite.pem", *tls["console"])
    r = _get(ctx, tls["port"], pki.nom_portail("ACME"))
    assert r.status_code == 200 and r.json()["client"] == "ACME"


def test_tls_mutuel_refuse_une_connexion_sans_certificat(tls):
    import ssl
    ctx = ssl.create_default_context(cafile=f"{tls['dir']}/autorite.pem")
    with pytest.raises((httpx.HTTPError, ssl.SSLError, OSError)):
        _get(ctx, tls["port"], pki.nom_portail("ACME"))


def test_tls_mutuel_le_certificat_d_un_portail_ne_sert_pas_de_certificat_client(tls):
    """Un portail compromis (DELTA) ne peut pas se présenter comme la console auprès d'un autre portail."""
    import ssl
    ctx = pki.contexte_console(f"{tls['dir']}/autorite.pem", *tls["delta"])
    with pytest.raises((httpx.HTTPError, ssl.SSLError, OSError)):
        _get(ctx, tls["port"], pki.nom_portail("ACME"))


def test_tls_mutuel_la_console_refuse_un_portail_d_un_autre_client(tls):
    """La console qui croit joindre DELTA refuse ACME (le nom du certificat porte la clé du client)."""
    import ssl
    ctx = pki.contexte_console(f"{tls['dir']}/autorite.pem", *tls["console"])
    with pytest.raises((httpx.HTTPError, ssl.SSLError, OSError)):
        _get(ctx, tls["port"], pki.nom_portail("DELTA"))


def test_tls_une_autre_autorite_est_refusee(tls, tmp_path):
    import ssl
    autre = str(tmp_path / "autre")
    pki.creer_autorite(autre)
    intrus = pki.emettre_console(autre)
    ctx = pki.contexte_console(f"{tls['dir']}/autorite.pem", *intrus)
    with pytest.raises((httpx.HTTPError, ssl.SSLError, OSError)):
        _get(ctx, tls["port"], pki.nom_portail("ACME"))


def test_image_inseree_par_le_client_dans_un_commentaire(banc, alert):
    """L'image déposée depuis l'éditeur garde son lien dans le commentaire rejoué, et son contenu revient sur le
    portail (elle fait partie de l'échange affiché, contrairement à un fichier déposé, R57)."""
    from PIL import Image
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = banc.activer()
    buf = io.BytesIO()
    Image.new("RGB", (8, 8), (200, 30, 30)).save(buf, "PNG")
    r = c.post("/api/v1/tickets/ACME-1/attachments", data={**REG, "embedded": "true"},
               files={"file": ("capture.png", buf.getvalue(), "image/png")})
    assert r.status_code == 201, r.text
    provisoire = r.json()["id"]
    html = f'<p>Voici l\'écran : <img src="/api/v1/attachments/{provisoire}/content"></p>'
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": html}).status_code == 201
    assert banc.cycle()["ok"]
    t = banc.db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    image = banc.db.scalars(select(Attachment).where(Attachment.ticket_id == t.id, Attachment.kind == "image")).one()
    assert image.id != provisoire
    corps = banc.db.scalars(select(Comment).where(Comment.ticket_id == t.id)).one().body_html
    assert f"/api/v1/attachments/{image.id}/content" in corps and provisoire not in corps
    fiche = c.get("/api/v1/tickets/ACME-1").json()
    assert any(image.id in x["body_html"] for x in fiche["comments"])
    assert c.get(f"/api/v1/attachments/{image.id}/content").status_code == 200
    assert banc.pdb.get(Attachment, provisoire) is None


def test_la_file_d_envoi_survit_au_menage_meme_vide(banc, alert):
    """SQLite réutilise les numéros d'une table vidée : le ménage de la file garde la dernière ligne vue, sinon un
    changement suivant passerait sous le curseur du portail et ne partirait jamais (seule la comparaison horaire le
    rattraperait)."""
    from keryx.models import SyncFile
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    assert banc.cycle()["ok"]
    # Le ménage garde les lignes récentes (fenêtre de relecture) : celles-ci sont vieillies pour qu'il les retire.
    for f in banc.db.scalars(select(SyncFile)):
        f.created_at = f.created_at - synchro.FENETRE_FILE - timedelta(minutes=1)
    banc.db.commit()
    synchro.nettoyer_file(banc.console.state.SessionLocal)
    a = login(banc.console, banc.db, "analyst_acme")
    a.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Après le ménage.</p>", "visible_client": True})
    banc.db.rollback()
    curseur = banc.db.get(Portail, banc.portail_id).file_curseur
    assert all(f.id > curseur for f in banc.db.scalars(select(SyncFile)) if f.id != curseur)
    r = banc.cycle(complet=False)
    assert r["ok"] and r["envoyes"] >= 1, r
    assert any("Après le ménage" in c.body_html for c in banc.pdb.scalars(select(Comment)))


def test_portail_sqlite_copie_vers_postgresql_sans_perte(tmp_path, settings, db, world, alert, monkeypatch):
    """Passage d'un portail 0.14.0 (SQLite) à la base PostgreSQL du kit (ADR-0038) : `keryx copier-base` garde le
    compte activé du client (secrets qui n'existent que sur le portail), ses tickets, le suivi de synchronisation et
    le journal ; la synchronisation reprend sans renvoi complet. Cible PostgreSQL sous KERYX_TEST_PG_URL."""
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    from keryx import copie_base
    b = Banc(tmp_path, settings, db, world, f"sqlite:///{tmp_path}/ancien-portail.db")
    assert ingest(b.console, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).status_code in (200, 201)
    c = b.activer()
    assert c.get("/api/v1/tickets").status_code == 200
    b.pdb.close()
    racine = Path(__file__).parents[1]
    cfg = Config(str(racine / "alembic.ini"))
    cfg.set_main_option("script_location", str(racine / "migrations"))
    monkeypatch.setenv("KERYX_DATABASE_URL", b.ps.database_url)
    command.stamp(cfg, "head")
    url, supprimer = _base_portail(tmp_path, "nouveau-portail")
    monkeypatch.setenv("KERYX_DATABASE_URL", url)
    command.upgrade(cfg, "head")
    try:
        copies = copie_base.copier(b.ps.database_url, url)
        assert copies["users"] >= 1 and copies["sync_recus"] >= 1
        # Le portail repart sur la nouvelle base : le client se connecte avec le mot de passe choisi sur l'ancien.
        nb = Banc.__new__(Banc)
        nb.__dict__.update(b.__dict__)
        nb.ps = dataclasses.replace(b.ps, database_url=url)
        nb.portail = create_app(nb.ps)
        nb.pdb = session_de_test(make_session_factory(make_engine(url, immediate=False)))
        nb.sync = create_sync_app(nb.portail.state.settings, SessionLocal=nb.portail.state.SessionLocal)
        cl = TestClient(nb.portail)
        r = cl.post("/api/v1/auth/login", json={"username": "client_acme", "password": PASSWORD + "-portail"})
        assert r.status_code == 200 and r.json()["next"] == "totp", r.text
        r = nb.cycle()
        assert r["ok"] and r.get("envoyes", 0) == 0, r          # rien à renvoyer : versions reçues copiées
        nb.pdb.close()
    finally:
        if supprimer:
            import gc
            gc.collect()
            supprimer()


def test_reprise_d_un_portail_reinstalle_sur_une_base_neuve(tmp_path, banc, alert):
    """Portail perdu, réinstallé sur une base neuve : sans réinitialisation, la console croit tout envoyé et le
    portail reste vide. « Réinitialiser » renvoie toute la projection ; le journal de l'ancienne installation reste
    dans la console, celui de la nouvelle est copié à part et vérifié ; les comptes du client sont à réactiver."""
    from keryx.models import Ticket
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    admin = login(banc.console, banc.db, "admin")      # une seule connexion : un code TOTP ne sert qu'une fois
    banc.activer(admin=admin).get("/api/v1/tickets")
    assert banc.cycle()["ok"]
    ancien = banc.db.scalar(select(func.count()).select_from(AuditPortail).where(AuditPortail.generation == 1))
    assert ancien >= 2
    url, supprimer = _base_portail(tmp_path, "reinstalle")
    try:
        banc.remplacer_portail(url)
        # Sans réinitialisation, la console voit seule que le journal du portail est revenu en arrière (ADR-0048,
        # section 16.2) : elle renvoie tout et remet à zéro le compte activé sur l'ancien portail.
        r = banc.cycle(complet=True)
        assert r["ok"] and r["recul"]["point_commun"] == 0 and r["recul"]["comptes_a_reactiver"] == ["client_acme"], r
        assert banc.pdb.scalar(select(func.count()).select_from(Ticket)) >= 1
        assert admin.post("/api/v1/admin/portails/ACME/reinitialiser", json={"confirmer": "DELTA"}).status_code == 422
        assert login(banc.console, banc.db, "analyst_acme").post(
            "/api/v1/admin/portails/ACME/reinitialiser", json={"confirmer": "ACME"}).status_code == 403
        r = admin.post("/api/v1/admin/portails/ACME/reinitialiser", json={"confirmer": "acme"})
        assert r.status_code == 200, r.text
        assert r.json()["comptes_a_reactiver"] == ["client_acme"] and r.json()["etat"]["generation"] == 3
        banc.db.rollback()
        assert banc.cycle()["ok"]
        attendus = banc.db.scalar(select(func.count()).select_from(Ticket).where(
            Ticket.tenant_id == banc.world["tenants"]["ACME"].id))
        assert attendus >= 1 and banc.pdb.scalar(select(func.count()).select_from(Ticket)) == attendus
        # Le client se réactive avec un nouveau code ; le journal de la nouvelle installation est copié et vérifié.
        banc.activer(admin=admin).get("/api/v1/tickets")
        assert banc.cycle()["ok"]
        p = banc.db.get(Portail, banc.portail_id)
        assert p.audit_rompu_seq is None
        nouveau = banc.db.scalars(select(AuditPortail).where(AuditPortail.generation == 3)).all()
        assert nouveau and nouveau[0].seq == 1 and all(e.verifie for e in nouveau)
        assert banc.db.scalar(select(func.count()).select_from(AuditPortail).where(AuditPortail.generation == 1)) == ancien
        actions = banc.db.scalars(select(audit.AuditEntry.action)).all()
        assert "portail.reinitialiser" in actions
    finally:
        banc.pdb.close()
        if supprimer:
            import gc
            gc.collect()
            supprimer()


def test_reprise_n_accepte_plus_un_code_d_activation_deja_utilise(tmp_path, banc, alert):
    """Le code d'activation utilisé sur l'ancien portail n'y était effacé que localement : renvoyé tel quel au portail
    réinstallé, il redevenait valable jusqu'à son échéance. La réinitialisation l'efface dans la console."""
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    admin = login(banc.console, banc.db, "admin")
    code = admin.post("/api/v1/admin/users/client_acme/reset-2fa").json()["enrollment_code"]
    assert banc.cycle()["ok"]
    c = TestClient(banc.portail)
    assert c.post("/api/v1/auth/login", json={"username": "client_acme", "password": code}).status_code == 200
    secret = c.post("/api/v1/auth/enroll/start", json={"activation_code": code}).json()["totp_secret"]
    assert c.post("/api/v1/auth/enroll/finish",
                  json={"code": pyotp.TOTP(secret).now(), "new_password": PASSWORD + "-portail"}).status_code == 200
    url, supprimer = _base_portail(tmp_path, "code")
    try:
        banc.remplacer_portail(url)
        assert admin.post("/api/v1/admin/portails/ACME/reinitialiser", json={"confirmer": "ACME"}).status_code == 200
        banc.db.rollback()
        assert banc.cycle()["ok"]
        assert banc.pdb.scalars(select(User).where(User.username == "client_acme")).first() is not None
        r = TestClient(banc.portail).post("/api/v1/auth/login", json={"username": "client_acme", "password": code})
        assert r.status_code == 401
        # Un nouveau code, lui, active le compte sur le portail réinstallé.
        banc.activer(admin=admin).get("/api/v1/tickets")
    finally:
        banc.pdb.close()
        if supprimer:
            import gc
            gc.collect()
            supprimer()


def test_reinitialiser_un_portail_en_place_ne_le_fige_pas(banc, alert):
    """Réinitialisation d'un portail qui n'a pas été réinstallé (erreur, portail restauré, second clic) : les numéros
    de version sont gardés, donc le portail accepte la suite. Avant, ils repartaient de 1 : le portail ignorait tout,
    désactivation d'un compte comprise, et la console le croyait à jour."""
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    admin = login(banc.console, banc.db, "admin")
    assert banc.cycle()["ok"]
    for nom in ("A", "B", "C"):                       # le compte a déjà été envoyé plusieurs fois
        assert admin.patch("/api/v1/admin/users/client_acme", json={"display_name": nom}).status_code == 200
        banc.db.rollback()
        assert banc.cycle()["ok"]
    assert admin.post("/api/v1/admin/portails/ACME/reinitialiser", json={"confirmer": "ACME"}).status_code == 200
    assert admin.post("/api/v1/admin/portails/ACME/reinitialiser", json={"confirmer": "ACME"}).status_code == 200
    banc.db.rollback()
    assert admin.patch("/api/v1/admin/users/client_acme", json={"active": False}).status_code == 200
    banc.db.rollback()
    assert banc.cycle(complet=True)["ok"]
    compte = banc.pdb.scalars(select(User).where(User.username == "client_acme")).first()
    assert compte.active is False
    console = banc.db.scalars(select(User).where(User.username == "client_acme")).first()
    assert banc.pdb.get(SyncRecu, ("compte", console.id)).version == banc.db.get(
        SyncVersion, (console.tenants[0].id, "compte", console.id)).version


def test_commande_reinitialiser_portail(banc, monkeypatch, capsys):
    from keryx.cli import main as cli_main
    monkeypatch.setenv("KERYX_DATABASE_URL", banc.cs.database_url)
    monkeypatch.setenv("KERYX_SECRET_KEY", banc.cs.secret_key)
    monkeypatch.setenv("KERYX_MODE", "console")
    assert cli_main(["reinitialiser-portail", "ACME", "--confirm", "DELTA"]) == 2
    assert cli_main(["reinitialiser-portail", "ACME", "--confirm", "ACME"]) == 0
    out = capsys.readouterr().out
    assert "installation n° 2" in out and "client_acme" in out
    banc.db.rollback()
    assert banc.db.get(Portail, banc.portail_id).generation == 2


def _copier_sqlite(source: str, cible: str) -> None:
    """Sauvegarde ou restauration d'une base SQLite par l'API de sauvegarde de SQLite (cohérente, base ouverte)."""
    import sqlite3
    a, b = sqlite3.connect(source), sqlite3.connect(cible)
    try:
        a.backup(b)
    finally:
        a.close()
        b.close()


def _portail_avec_deux_comptes_actives(banc, alert):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    admin = login(banc.console, banc.db, "admin")
    r = admin.post("/api/v1/admin/users", json={"username": "client_acme2", "display_name": "Second", "role": "client",
                                                "clients": ["ACME"], "password": "un-mot-de-passe-temporaire-long"})
    assert r.status_code == 201, r.text
    c1 = banc.activer(admin=admin)
    banc.activer("client_acme2", admin=admin)
    assert banc.cycle()["ok"]
    return admin, c1


def _connexion_portail(banc, username, password) -> int:
    return TestClient(banc.portail).post("/api/v1/auth/login", json={"username": username, "password": password}).status_code


@pytest.mark.skipif(bool(os.environ.get("KERYX_TEST_PG_URL")), reason="instantané de la base du portail : SQLite seulement")
def test_portail_restaure_d_une_sauvegarde_est_rattrape(tmp_path, banc, alert):
    """ADR-0048, section 16.2, défaut 1 : un portail restauré d'une sauvegarde n'était pas rattrapé. La console
    comparait ce qu'elle envoyait à son propre dernier envoi : un compte désactivé depuis la sauvegarde redevenait
    actif sur le portail, un mot de passe changé depuis y retrouvait son ancienne valeur. Elle voit maintenant le
    retour en arrière dans le journal du portail, renvoie tout et remet à zéro le seul compte touché."""
    admin, c1 = _portail_avec_deux_comptes_actives(banc, alert)
    chemin = banc.ps.database_url.removeprefix("sqlite:///")
    sauvegarde = str(tmp_path / "sauvegarde-portail.db")
    _copier_sqlite(chemin, sauvegarde)
    # Après la sauvegarde : le premier client change son mot de passe, l'Admin désactive le second, l'analyste
    # répond dans le ticket.
    nouveau_mdp = PASSWORD + "-change"
    r = c1.post("/api/v1/me/password", json={"current": PASSWORD + "-portail", "new": nouveau_mdp})
    assert r.status_code == 200, r.text
    assert admin.patch("/api/v1/admin/users/client_acme2", json={"active": False}).status_code == 200
    a = login(banc.console, banc.db, "analyst_acme")
    assert a.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Après la sauvegarde.</p>",
                                                           "visible_client": True}).status_code == 201
    banc.db.rollback()
    assert banc.cycle()["ok"]
    ancien = banc.db.scalar(select(func.count()).select_from(AuditPortail).where(AuditPortail.generation == 1))
    # Le portail est restauré de sa sauvegarde.
    _copier_sqlite(sauvegarde, chemin)
    banc.remplacer_portail(banc.ps.database_url)
    assert _connexion_portail(banc, "client_acme", PASSWORD + "-portail") == 200      # le défaut, avant le cycle
    r = banc.cycle()
    assert r["ok"] and r["recul"]["comptes_a_reactiver"] == ["client_acme"], r
    # Point commun : la tête restaurée, avant la connexion faite ci-dessus sur le portail restauré.
    assert r["recul"]["point_commun"] == r["recul"]["tete_portail"] - 1
    # Rien de ce que la console avait envoyé n'est perdu ; le compte désactivé l'est resté.
    second = banc.db.scalars(select(User).where(User.username == "client_acme2")).one()
    assert banc.pdb.get(User, second.id).active is False
    assert "<p>Après la sauvegarde.</p>" in [c.body_html for c in banc.pdb.scalars(select(Comment))]
    # Ni l'ancien mot de passe ni le nouveau n'ouvrent le compte touché ; le compte non touché garde les siens.
    assert _connexion_portail(banc, "client_acme", PASSWORD + "-portail") == 401
    assert _connexion_portail(banc, "client_acme", nouveau_mdp) == 401
    # La console garde la preuve : journal de l'installation intact, entrée d'audit, état du portail.
    p = banc.db.get(Portail, banc.portail_id)
    assert p.generation == 2 and p.recul_at is not None and [x["username"] for x in p.recul_comptes] == ["client_acme"]
    assert banc.db.scalar(select(func.count()).select_from(AuditPortail).where(AuditPortail.generation == 1)) == ancien
    assert "portail.recul" in banc.db.scalars(select(audit.AuditEntry.action)).all()
    vue = next(x for x in admin.get("/api/v1/admin/portails").json()["items"] if x["client"] == "ACME")
    assert vue["recul_at"] and vue["comptes_a_reactiver"] == ["client_acme"] and not vue["recul_a_examiner"]
    controle = admin.get("/api/v1/admin/system").json()["audit_controle"]
    assert [x["client"] for x in controle["portails_revenus"]] == ["ACME"]
    comptes = {x["username"]: x for x in admin.get("/api/v1/admin/users").json()["items"]}
    assert comptes["client_acme"]["enrolled"] is False
    # Le cycle suivant ne revoit pas de retour en arrière ; le journal repart sous l'installation suivante, depuis le
    # point commun (rien n'est copié ni exporté deux fois), vérifié.
    commun = r["recul"]["point_commun"]
    r = banc.cycle()
    assert r["ok"] and "recul" not in r, r
    copie = banc.db.scalars(select(AuditPortail).where(AuditPortail.generation == 2).order_by(AuditPortail.seq)).all()
    assert copie and copie[0].seq == commun + 1 and all(e.verifie for e in copie)
    # Le compte touché se réactive avec un nouveau code et sort de la liste.
    banc.activer(admin=admin).get("/api/v1/tickets")
    banc.db.rollback()
    assert banc.db.get(Portail, banc.portail_id).recul_comptes == []


@pytest.mark.skipif(bool(os.environ.get("KERYX_TEST_PG_URL")), reason="instantané de la base du portail : SQLite seulement")
def test_portail_restaure_qui_a_deja_ecrit_au_dela_est_rattrape(tmp_path, banc, alert):
    """Portail restauré qui a écrit dans son journal avant le cycle suivant, au-delà du numéro copié : la tête n'est
    plus plus basse, mais l'entrée de ce numéro n'a plus le même sceau."""
    admin, c1 = _portail_avec_deux_comptes_actives(banc, alert)
    chemin = banc.ps.database_url.removeprefix("sqlite:///")
    sauvegarde = str(tmp_path / "sauvegarde-portail.db")
    _copier_sqlite(chemin, sauvegarde)
    assert c1.post("/api/v1/me/password", json={"current": PASSWORD + "-portail", "new": PASSWORD + "-change"}).status_code == 200
    assert banc.cycle()["ok"]
    copiees = banc.db.scalar(select(func.max(AuditPortail.seq)).where(AuditPortail.generation == 1))
    _copier_sqlite(sauvegarde, chemin)
    banc.remplacer_portail(banc.ps.database_url)
    for _ in range(12):                                   # échecs de connexion : le journal du portail avance
        _connexion_portail(banc, "inconnu", "x" * 16)
    tete = banc.pdb.scalar(select(func.max(audit.AuditEntry.seq)))
    assert tete >= copiees
    r = banc.cycle()
    assert r["ok"] and r["recul"]["comptes_a_reactiver"] == ["client_acme"] and r["recul"]["point_commun"] < copiees, r
    p = banc.db.get(Portail, banc.portail_id)
    assert p.audit_rompu_seq is None and p.generation == 2


def test_un_portail_a_jour_n_est_pas_pris_pour_un_portail_restaure(banc, alert):
    admin, c1 = _portail_avec_deux_comptes_actives(banc, alert)
    for _ in range(3):
        c1.get("/api/v1/tickets")
        r = banc.cycle()
        assert r["ok"] and "recul" not in r, r
    p = banc.db.get(Portail, banc.portail_id)
    assert p.generation == 1 and p.recul_at is None


@pytest.mark.skipif(bool(os.environ.get("KERYX_TEST_PG_URL")), reason="instantané de la base du portail : SQLite seulement")
def test_portail_restaure_perd_aussi_ce_qui_lui_avait_ete_retire(tmp_path, banc, alert):
    """Revue du correctif : après la sauvegarde, un compte est rattaché à un autre client et retiré du portail. Le
    portail restauré l'a encore : le renvoi complet doit renvoyer aussi le retrait (fuite entre clients sinon)."""
    admin, _c1 = _portail_avec_deux_comptes_actives(banc, alert)
    chemin = banc.ps.database_url.removeprefix("sqlite:///")
    sauvegarde = str(tmp_path / "sauvegarde-portail.db")
    _copier_sqlite(chemin, sauvegarde)
    assert admin.patch("/api/v1/admin/users/client_acme2", json={"clients": ["DELTA"]}).status_code == 200
    banc.db.rollback()
    assert banc.cycle()["ok"]
    second = banc.db.scalars(select(User).where(User.username == "client_acme2")).one()
    assert banc.pdb.get(User, second.id) is None
    _copier_sqlite(sauvegarde, chemin)
    banc.remplacer_portail(banc.ps.database_url)
    assert banc.pdb.get(User, second.id) is not None                              # revenu avec la sauvegarde
    r = banc.cycle()
    assert r["ok"] and "recul" in r, r
    assert banc.pdb.get(User, second.id) is None
    assert _connexion_portail(banc, "client_acme2", PASSWORD + "-portail") == 401


@pytest.mark.skipif(bool(os.environ.get("KERYX_TEST_PG_URL")), reason="instantané de la base du portail : SQLite seulement")
def test_saisie_faite_avec_un_ancien_secret_n_est_pas_rejouee(tmp_path, banc, alert):
    """Revue du correctif : le client change son mot de passe (il a fuité) ; le portail est restauré ; une session
    ouverte avant la sauvegarde y revit et commente. Le compte est remis à zéro et la saisie n'est pas rejouée."""
    admin, c1 = _portail_avec_deux_comptes_actives(banc, alert)
    chemin = banc.ps.database_url.removeprefix("sqlite:///")
    sauvegarde = str(tmp_path / "sauvegarde-portail.db")
    _copier_sqlite(chemin, sauvegarde)
    assert c1.post("/api/v1/me/password", json={"current": PASSWORD + "-portail", "new": PASSWORD + "-change"}).status_code == 200
    assert banc.cycle()["ok"]
    _copier_sqlite(sauvegarde, chemin)
    banc.remplacer_portail(banc.ps.database_url)
    assert c1.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>ANCIEN-SECRET</p>"}).status_code == 201
    r = banc.cycle()
    assert r["ok"] and r["recul"]["comptes_a_reactiver"] == ["client_acme"], r
    assert not banc.db.scalars(select(Comment).where(Comment.body_html.contains("ANCIEN-SECRET"))).first()
    refus = banc.db.scalars(select(audit.AuditEntry).where(audit.AuditEntry.action == "portail.saisie_refusee")).all()
    assert refus and "ancien secret" in refus[-1].details["motif"]
    assert c1.get("/api/v1/me").status_code == 401                                # session effacée par le portail


@pytest.mark.skipif(bool(os.environ.get("KERYX_TEST_PG_URL")), reason="instantané de la base du portail : SQLite seulement")
def test_retours_en_arriere_repetes_bornes_et_tous_les_comptes_remis_a_zero(tmp_path, banc, alert, monkeypatch):
    """Revue du correctif : un portail qui revient en arrière à répétition (défaillant, bascules successives, ou
    compromis) faisait tout renvoyer et remettre les comptes à zéro à chaque cycle. Un second retour en arrière dans
    l'heure remet à zéro tous les comptes et signale le portail à examiner ; au plus un renvoi complet toutes les cinq
    minutes ; les envois continuent (une désactivation part) ; « Réinitialiser » rend les anciens secrets inutiles."""
    admin, c1 = _portail_avec_deux_comptes_actives(banc, alert)
    chemin = banc.ps.database_url.removeprefix("sqlite:///")
    sauvegarde = str(tmp_path / "sauvegarde-portail.db")
    _copier_sqlite(chemin, sauvegarde)
    assert c1.post("/api/v1/me/password", json={"current": PASSWORD + "-portail", "new": PASSWORD + "-change"}).status_code == 200
    assert banc.cycle()["ok"]
    _copier_sqlite(sauvegarde, chemin)
    banc.remplacer_portail(banc.ps.database_url)
    r = banc.cycle()
    assert r["ok"] and r["recul"]["comptes_a_reactiver"] == ["client_acme"] and not r["recul"]["a_examiner"], r
    assert banc.cycle()["ok"]                       # la copie de l'installation suivante avance
    _copier_sqlite(sauvegarde, chemin)
    banc.remplacer_portail(banc.ps.database_url)
    r = banc.cycle()                                # moins de cinq minutes après le renvoi complet : ce cycle s'arrête
    assert not r["ok"] and "plusieurs fois" in r["erreur"], r
    assert banc.db.get(Portail, banc.portail_id).recul_a_examiner
    monkeypatch.setattr(synchro, "RECUL_INTERVALLE", timedelta(0))
    r = banc.cycle()
    assert r["ok"] and r["recul"]["a_examiner"], r
    assert sorted(r["recul"]["comptes_a_reactiver"]) == ["client_acme", "client_acme2"]
    actions = banc.db.scalars(select(audit.AuditEntry.action)).all()
    assert actions.count("portail.recul") == 1 and actions.count("portail.recul_repete") == 1
    controle = admin.get("/api/v1/admin/system").json()["audit_controle"]
    assert [x["client"] for x in controle["portails_revenus"] if x["a_examiner"]] == ["ACME"]
    # Les envois continuent : une désactivation part.
    assert admin.patch("/api/v1/admin/users/client_acme2", json={"active": False}).status_code == 200
    banc.db.rollback()
    assert banc.cycle()["ok"]
    second = banc.db.scalars(select(User).where(User.username == "client_acme2")).one()
    assert banc.pdb.get(User, second.id).active is False
    # Compte désactivé : il sort de la liste à réactiver.
    vue = next(x for x in admin.get("/api/v1/admin/portails").json()["items"] if x["client"] == "ACME")
    assert vue["comptes_a_reactiver"] == ["client_acme"] and vue["recul_a_examiner"]
    # Réinitialisation après examen : l'examen est clos ; même restauré, le portail n'accepte plus l'ancien secret.
    _copier_sqlite(sauvegarde, chemin)
    banc.remplacer_portail(banc.ps.database_url)
    assert admin.post("/api/v1/admin/portails/ACME/reinitialiser", json={"confirmer": "ACME"}).status_code == 200
    banc.db.rollback()
    assert banc.cycle()["ok"]
    assert not banc.db.get(Portail, banc.portail_id).recul_a_examiner
    assert _connexion_portail(banc, "client_acme", PASSWORD + "-portail") == 401


@pytest.mark.skipif(bool(os.environ.get("KERYX_TEST_PG_URL")), reason="instantané de la base du portail : SQLite seulement")
def test_retour_en_arriere_vu_meme_quand_la_copie_du_journal_est_en_retard(tmp_path, banc, alert, monkeypatch):
    """Revue du correctif : la copie du journal avance par lots ; en retard, la dernière entrée copiée est sous la tête
    restaurée. La plus haute tête vue sert alors de référence, et tous les comptes sont remis à zéro (les changements
    de secret de la partie non copiée ne sont pas connus)."""
    admin, c1 = _portail_avec_deux_comptes_actives(banc, alert)
    monkeypatch.setattr(synchro, "AUDIT_PAR_APPEL", 1)
    chemin = banc.ps.database_url.removeprefix("sqlite:///")
    sauvegarde = str(tmp_path / "sauvegarde-portail.db")
    mdp = PASSWORD + "-portail"
    for i in range(3):
        assert c1.post("/api/v1/me/password", json={"current": mdp, "new": f"{PASSWORD}-v{i}"}).status_code == 200
        mdp = f"{PASSWORD}-v{i}"
    _copier_sqlite(chemin, sauvegarde)
    for i in range(3, 6):
        assert c1.post("/api/v1/me/password", json={"current": mdp, "new": f"{PASSWORD}-v{i}"}).status_code == 200
        mdp = f"{PASSWORD}-v{i}"
    assert admin.patch("/api/v1/admin/users/client_acme2", json={"active": False}).status_code == 200
    banc.db.rollback()
    assert banc.cycle()["ok"]
    p = banc.db.get(Portail, banc.portail_id)
    copiees = banc.db.scalar(select(func.max(AuditPortail.seq)).where(AuditPortail.generation == 1))
    sauve = sqlite_tete(sauvegarde)
    assert copiees < sauve < p.tete_vue_seq                       # la copie est en retard sur la tête restaurée
    _copier_sqlite(sauvegarde, chemin)
    banc.remplacer_portail(banc.ps.database_url)
    r = banc.cycle()
    assert r["ok"] and "client_acme" in r["recul"]["comptes_a_reactiver"], r
    second = banc.db.scalars(select(User).where(User.username == "client_acme2")).one()
    assert banc.pdb.get(User, second.id).active is False
    assert _connexion_portail(banc, "client_acme", f"{PASSWORD}-v2") == 401      # mot de passe de la sauvegarde


def sqlite_tete(chemin: str) -> int:
    import sqlite3
    c = sqlite3.connect(chemin)
    try:
        return c.execute("SELECT max(seq) FROM audit_log").fetchone()[0]
    finally:
        c.close()
