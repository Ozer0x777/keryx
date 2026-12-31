"""Correctifs de la revue de la 0.19.0 : synchronisation de la console vers les portails, rejeu des dépôts du client,
kit du portail (constats E1, E3, M5, M6, M7, M10, F19).
[PDIS IV.2.3.a, l ; IV.3.8.d, g ; IV.3.10 ; IV.3.13.b, c ; OWASP ASVS 5.0.0 5.2, 15.4, 16.5]"""
import io
import os
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from fastapi.responses import Response
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from keryx import attachments as att
from keryx import portee, synchro
from keryx.ids import utcnow
from keryx.models import (
    Attachment,
    AuditEntry,
    Comment,
    Notification,
    Portail,
    RepereInstance,
    Saisie,
    SaisieRejouee,
    SyncFile,
    SyncRecu,
    SyncVersion,
    Tenant,
    Ticket,
    User,
)
from keryx.s3store import StorageError

from .conftest import ALERT_NO_MITRE, ALERT_SSH_BRUTEFORCE, ingest, login
from .test_portail_synchro import REG, Banc, _base_portail, zip_bytes

RACINE = Path(__file__).resolve().parent.parent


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


# ------------------------------------------------------------------------------------------------ E1
class ReponsePerdue(TestClient):
    """Le portail applique le lot, mais sa réponse n'arrive pas à la console (délai dépassé), une seule fois."""
    perdre = True
    ancien_portail = False

    def post(self, url, **k):
        r = super().post(url, **k)
        if url == "/sync/v1/objets" and ReponsePerdue.perdre:
            ReponsePerdue.perdre = False
            assert r.status_code == 200
            raise httpx.ReadTimeout("réponse perdue après application par le portail")
        if url == "/sync/v1/objets" and ReponsePerdue.ancien_portail:
            corps = r.json()
            corps.pop("versions", None)          # un portail 0.19.0 ne rend pas ses numéros de version
            return httpx.Response(200, json=corps, request=r.request)
        return r


@pytest.mark.parametrize("ancien_portail", [False, True], ids=["portail-a-jour", "portail-0.19.0"])
def test_e1_compte_desactive_arrive_au_portail_apres_une_reponse_perdue(banc, alert, ancien_portail):
    """Le portail a appliqué un envoi que la console n'a pas pu noter : le changement suivant du même objet repart avec
    un numéro que le portail a déjà. La console ne le tient plus pour appliqué : elle le renvoie avec un numéro
    supérieur, dans le même cycle."""
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = banc.activer()
    assert c.get("/api/v1/tickets/ACME-1").status_code == 200
    admin = login(banc.console, banc.db, "admin")
    assert admin.patch("/api/v1/admin/users/client_acme", json={"display_name": "Client ACME renommé"}).status_code == 200
    ReponsePerdue.perdre, ReponsePerdue.ancien_portail = True, ancien_portail
    banc.ouvrir = lambda _p: ReponsePerdue(banc.sync, base_url="https://10.30.0.11:8443")
    assert not banc.cycle()["ok"]
    uid = banc.world["users"]["client_acme"].id
    acme = banc.world["tenants"]["ACME"].id
    assert banc.pdb.get(User, uid).display_name == "Client ACME renommé"          # appliqué par le portail
    assert banc.pdb.get(SyncRecu, ("compte", uid)).version == banc.db.get(SyncVersion, (acme, "compte", uid)).version + 1
    # Avant le cycle suivant, l'Admin désactive le compte.
    assert admin.patch("/api/v1/admin/users/client_acme", json={"active": False}).status_code == 200
    r = banc.cycle()
    assert r["ok"], r
    banc.db.expire_all()
    banc.pdb.expire_all()
    assert banc.pdb.get(User, uid).active is False, "le portail a reçu la désactivation"
    assert c.get("/api/v1/tickets/ACME-1").status_code == 401, "la session du client est fermée"
    assert banc.pdb.get(SyncRecu, ("compte", uid)).version == banc.db.get(SyncVersion, (acme, "compte", uid)).version
    r = banc.cycle(complet=True)
    assert r["ok"] and r["envoyes"] == 0, r                                         # console et portail d'accord


def test_e1_un_objet_toujours_ignore_n_est_pas_tenu_pour_envoye(banc, alert):
    """Écart de versions que les reprises du cycle ne comblent pas (portail qui ne rend pas ses numéros) : la console ne
    note pas l'empreinte, et le cycle suivant est une comparaison complète, jusqu'à ce que le portail applique."""
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    assert banc.cycle()["ok"]
    t = banc.db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    recu = banc.pdb.get(SyncRecu, ("ticket", t.id))
    recu.version += 10                                # le portail est en avance de dix versions
    banc.pdb.commit()
    a = login(banc.console, banc.db, "analyst_acme")
    assert a.post("/api/v1/tickets/ACME-1/status", json={"status": "en_evaluation"}).status_code == 200
    ReponsePerdue.perdre, ReponsePerdue.ancien_portail = False, True
    banc.ouvrir = lambda _p: ReponsePerdue(banc.sync, base_url="https://10.30.0.11:8443")
    r = banc.cycle(complet=False)
    assert r["ok"] and t.id not in r["tickets_recus"], r
    assert banc.pdb.get(Ticket, t.id).status == "nouveau"
    assert banc.db.get(Portail, banc.portail_id).reconcilie_at is None             # prochain cycle : complet
    for _ in range(4):
        assert banc.cycle()["ok"]
    banc.pdb.expire_all()
    assert banc.pdb.get(Ticket, t.id).status == "en_evaluation"
    assert banc.db.get(Portail, banc.portail_id).reconcilie_at is not None


# ------------------------------------------------------------------------------------------------ E3
def _portail_qui_repond(reponse_etat):
    app = FastAPI()

    @app.get("/sync/v1/etat")
    def etat():
        return reponse_etat
    return app


class PortailHostile:
    """Portail compromis : JSON valide, mais d'une forme inattendue."""

    def __init__(self, cle):
        self.cle = cle

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get(self, url, **k):
        req = httpx.Request("GET", "https://x" + url)
        if url == "/sync/v1/etat":
            return httpx.Response(200, json={"client": self.cle}, request=req)
        return httpx.Response(200, json={"items": [42]}, request=req)

    def post(self, url, **k):
        return httpx.Response(200, json={}, request=httpx.Request("POST", "https://x" + url))


def _second_portail(banc):
    delta = banc.world["tenants"]["DELTA"]
    p2 = Portail(tenant_id=delta.id, url="https://10.30.0.12:8443", adresse="https://delta.portail.exemple.fr")
    banc.db.add(p2)
    banc.db.get(Tenant, delta.id).contact_emails = ["rssi@delta.exemple.fr"]
    banc.db.commit()
    return p2.id


def test_e3_un_portail_qui_repond_mal_n_arrete_pas_les_autres(banc, monkeypatch):
    id_delta = _second_portail(banc)
    appels = []

    def ouvrir(_settings, sp):
        appels.append(sp.cle)
        if sp.cle == "ACME":
            return TestClient(_portail_qui_repond([]), base_url="https://10.30.0.11:8443")      # liste au lieu d'un objet
        return TestClient(banc.sync, base_url="https://10.30.0.12:8443")                        # sert ACME, pas DELTA
    monkeypatch.setattr(synchro, "ouvrir_tls", ouvrir)
    s = banc.console.state
    assert synchro.cycle(banc.console, s.SessionLocal, s.settings, s.box) == 2
    assert sorted(appels) == ["ACME", "DELTA"]
    banc.db.rollback()
    p_acme = banc.db.get(Portail, banc.portail_id)
    assert p_acme.dernier_echec_at is not None and "inattendue" in p_acme.derniere_erreur
    assert banc.db.get(Portail, id_delta).dernier_echec_at is not None


def test_e3_les_notifications_des_autres_clients_sont_liberees(banc, alert, monkeypatch):
    _second_portail(banc)
    delta = banc.world["tenants"]["DELTA"]
    assert ingest(banc.console, banc.world["keys"]["DELTA"], alert(ALERT_SSH_BRUTEFORCE)).status_code in (200, 201, 202)
    n = banc.db.scalars(select(Notification).where(Notification.tenant_id == delta.id)).one()
    assert n.status == "attente_portail"
    n.ts = n.ts - timedelta(minutes=30)
    banc.db.commit()
    vus = []

    def ouvrir(_settings, sp):
        vus.append(sp.cle)
        if sp.cle == "ACME":
            return PortailHostile("ACME")
        raise httpx.ConnectError("portail de DELTA coupé")
    monkeypatch.setattr(synchro, "ouvrir_tls", ouvrir)
    s = banc.console.state
    synchro.cycle(banc.console, s.SessionLocal, s.settings, s.box)
    banc.db.expire_all()
    assert set(vus) == {"ACME", "DELTA"}
    n = banc.db.scalars(select(Notification).where(Notification.tenant_id == delta.id)).one()
    assert n.status != "attente_portail" and n.portail == "retard"
    assert banc.db.get(Portail, banc.portail_id).derniere_erreur


def test_e3_une_erreur_imprevue_dans_un_portail_n_arrete_pas_le_cycle(banc, alert, monkeypatch):
    """Dernier filet : même si la synchronisation d'un portail lève une exception que rien n'a prévue, les portails
    suivants sont traités, l'échec est noté et les notifications en retard partent."""
    _second_portail(banc)
    delta = banc.world["tenants"]["DELTA"]
    ingest(banc.console, banc.world["keys"]["DELTA"], alert(ALERT_SSH_BRUTEFORCE))
    n = banc.db.scalars(select(Notification).where(Notification.tenant_id == delta.id)).one()
    n.ts = n.ts - timedelta(minutes=30)
    banc.db.commit()
    vus = []

    def casse(app, SessionLocal, settings, box, pid, **k):
        vus.append(pid)
        raise MemoryError("imprévu")
    monkeypatch.setattr(synchro, "synchroniser", casse)
    s = banc.console.state
    assert synchro.cycle(banc.console, s.SessionLocal, s.settings, s.box) == 2
    assert len(vus) == 2
    banc.db.expire_all()
    assert banc.db.get(Portail, banc.portail_id).dernier_echec_at is not None
    assert banc.db.scalars(select(Notification).where(Notification.tenant_id == delta.id)).one().status != "attente_portail"


@pytest.mark.parametrize("reponse", [[], {"items": 3}, {"items": [42]}, {"items": [{"id": 7, "op": "piece"}]},
                                     {"items": [{"id": "a", "op": "inconnue", "user_id": "u", "params": {}}]}])
def test_e3_saisies_de_forme_inattendue(banc, reponse):
    class Faux(PortailHostile):
        def get(self, url, **k):
            req = httpx.Request("GET", "https://x" + url)
            if url == "/sync/v1/etat":
                return httpx.Response(200, json={"client": "ACME"}, request=req)
            return httpx.Response(200, json=reponse, request=req)
    banc.ouvrir = lambda _p: Faux("ACME")
    r = banc.cycle()
    assert not r["ok"] and "inattendue" in r["erreur"], r


# ------------------------------------------------------------------------------------------------ M5
def test_m5_une_ligne_de_la_file_sous_le_curseur_est_encore_lue(banc, alert):
    """Une ligne récente de la file d'envoi dont le numéro est sous le curseur du portail (transaction validée après une
    autre de numéro supérieur) est lue au cycle suivant, et le ménage de la file ne la retire pas avant."""
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    assert banc.cycle()["ok"]
    p = banc.db.get(Portail, banc.portail_id)
    p.file_curseur += 5                       # comme si cinq lignes de numéro supérieur avaient déjà été vues
    banc.db.commit()
    a = login(banc.console, banc.db, "analyst_acme")
    r = a.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Validé en retard.</p>", "visible_client": True})
    assert r.status_code == 201, r.text
    banc.db.rollback()
    curseur = banc.db.get(Portail, banc.portail_id).file_curseur
    assert banc.db.scalar(select(func.max(SyncFile.id))) <= curseur
    synchro.nettoyer_file(banc.console.state.SessionLocal)
    r = banc.cycle(complet=False)
    assert r["ok"] and r["envoyes"] >= 1, r
    assert any("Validé en retard" in c.body_html for c in banc.pdb.scalars(select(Comment)))
    assert banc.db.get(Portail, banc.portail_id).file_curseur == curseur           # le curseur ne recule pas
    r = banc.cycle(complet=False)
    assert r["ok"] and r["envoyes"] == 0, r                                         # relue, mais pas renvoyée


def test_m5_le_menage_retire_les_lignes_anciennes_deja_vues(banc, alert):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    assert banc.cycle()["ok"]
    curseur = banc.db.get(Portail, banc.portail_id).file_curseur
    for f in banc.db.scalars(select(SyncFile)):
        f.created_at = utcnow() - synchro.FENETRE_FILE - timedelta(minutes=1)
    banc.db.commit()
    synchro.nettoyer_file(banc.console.state.SessionLocal)
    banc.db.rollback()
    assert [f.id for f in banc.db.scalars(select(SyncFile))] == [curseur]


@pytest.mark.skipif(not os.environ.get("KERYX_TEST_PG_URL"), reason="deux transactions d'écriture ouvertes : PostgreSQL")
def test_m5_changement_valide_en_retard_sous_postgresql(banc, alert):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_NO_MITRE))
    assert banc.cycle()["ok"] and banc.cycle()["ok"]
    a = login(banc.console, banc.db, "analyst_acme")
    # Transaction A : modifie ACME-1 ; sa ligne de file est numérotée (flush), pas encore validée.
    sa = portee.session_systeme(banc.console.state.SessionLocal, "essai de la file d'envoi")
    t1 = sa.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    t1.titre_client = "Titre corrigé par l'équipe"
    sa.flush()
    id_a = sa.scalar(select(func.max(SyncFile.id)))
    # Transaction B : un commentaire visible sur ACME-2, validé tout de suite, de numéro supérieur.
    r = a.post("/api/v1/tickets/ACME-2/comments", json={"body_html": "<p>Nous analysons.</p>", "visible_client": True})
    assert r.status_code == 201, r.text
    assert banc.cycle(complet=False)["ok"]                 # la synchronisation passe entre les deux validations
    synchro.nettoyer_file(banc.console.state.SessionLocal)
    sa.commit()
    sa.close()
    assert banc.db.get(Portail, banc.portail_id).file_curseur > id_a
    assert banc.cycle(complet=False)["ok"]
    banc.pdb.expire_all()
    assert banc.pdb.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one().titre_client == "Titre corrigé par l'équipe"


# ------------------------------------------------------------------------------------------------ M6
def _depot(banc, alert):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = banc.activer()
    r = c.post("/api/v1/tickets/ACME-1/attachments", data=REG, files={"file": ("journal.zip", zip_bytes(), "application/zip")})
    assert r.status_code == 201, r.text
    assert banc.pdb.scalars(select(Attachment)).one().storage_name
    return c


def test_m6_panne_passagere_du_stockage_le_depot_du_client_est_rejoue_ensuite(banc, alert, monkeypatch):
    c = _depot(banc, alert)
    r = c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Journal joint.</p>"})
    assert r.status_code == 201, r.text
    vrai = att.store

    def en_panne(*a, **k):
        raise StorageError("stockage objet injoignable")
    monkeypatch.setattr(att, "store", en_panne)
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 0, r
    # Rien n'est tranché : ni marque dans la console, ni refus sur le portail, qui garde le fichier du client. La
    # saisie suivante attend aussi : l'ordre des saisies est gardé.
    assert banc.db.scalars(select(SaisieRejouee)).all() == []
    assert [s.etat for s in banc.pdb.scalars(select(Saisie).order_by(Saisie.seq))] == ["en_attente", "en_attente"]
    assert banc.pdb.scalars(select(Attachment)).one().storage_name
    assert banc.db.scalar(select(func.count()).select_from(AuditEntry).where(AuditEntry.action == "portail.saisie_reportee")) == 1
    assert banc.cycle()["ok"]
    assert banc.db.scalar(select(func.count()).select_from(AuditEntry).where(AuditEntry.action == "portail.saisie_reportee")) == 1
    monkeypatch.setattr(att, "store", vrai)                 # le stockage revient
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 2, r
    banc.db.expire_all()
    banc.pdb.expire_all()
    assert [m.etat for m in banc.db.scalars(select(SaisieRejouee))] == ["appliquee", "appliquee"]
    assert [s.etat for s in banc.pdb.scalars(select(Saisie))] == ["appliquee", "appliquee"]
    piece = banc.db.scalars(select(Attachment)).one()
    assert piece.filename == "journal.zip" and piece.storage_name
    assert banc.db.scalars(select(RepereInstance)).all() == []


def test_m6_une_panne_qui_dure_finit_par_un_refus(banc, alert, monkeypatch):
    _depot(banc, alert)

    def en_panne(*a, **k):
        raise StorageError("stockage objet injoignable")
    monkeypatch.setattr(att, "store", en_panne)
    assert banc.cycle()["ok"]
    assert banc.db.scalars(select(SaisieRejouee)).all() == []
    monkeypatch.setattr(synchro, "REPORT_MAX", timedelta(0))          # le délai des nouveaux essais est écoulé
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 1, r
    marque = banc.db.scalars(select(SaisieRejouee)).one()
    assert marque.etat == "refusee" and "stockage" in marque.motif.lower()
    assert banc.pdb.scalars(select(Saisie)).one().etat == "refusee"


# ------------------------------------------------------------------------------------------------ M7
def _archive(mdp: str, taille: int) -> bytes:
    import pyzipper
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(mdp.encode())
        z.writestr("echantillon.bin", b"\0" * taille)
    return buf.getvalue()


def test_m7_archive_isolee_ouverte_avec_une_borne(banc):
    mdp = banc.console.state.settings.quarantine_password
    limite = 1024 * 1024
    assert synchro._ouvrir_archive(_archive(mdp, 1000), mdp, limite) == b"\0" * 1000
    bombe = _archive(mdp, 30 * limite)
    assert len(bombe) < limite
    with pytest.raises(HTTPException) as exc:
        synchro._ouvrir_archive(bombe, mdp, limite)
    assert exc.value.status_code == 413
    # Archive illisible (mot de passe de quarantaine différent, archive altérée) : pas un refus du dépôt du client.
    with pytest.raises(synchro.ArchiveIllisible):
        synchro._ouvrir_archive(b"pas une archive", mdp, limite)
    with pytest.raises(synchro.ArchiveIllisible):
        synchro._ouvrir_archive(_archive("autre mot de passe", 1000), mdp, limite)


def test_m7_une_archive_illisible_ne_detruit_pas_le_depot_du_client(banc, alert):
    _depot(banc, alert)
    FichierRemplace.faux = _portail_au_gros_fichier(_archive("autre mot de passe", 1000), isole="1")
    banc.ouvrir = lambda _p: FichierRemplace(banc.sync, base_url="https://10.30.0.11:8443")
    r = banc.cycle()
    assert not r["ok"] and "quarantaine" in r["erreur"], r
    assert banc.db.scalars(select(SaisieRejouee)).all() == []
    assert banc.pdb.scalars(select(Saisie)).one().etat == "en_attente"
    assert banc.pdb.scalars(select(Attachment)).one().storage_name


def _portail_au_gros_fichier(octets: bytes, isole: str = "0"):
    app = FastAPI()

    @app.get("/sync/v1/saisies/{sid}/fichier")
    def fichier(sid: str):
        return Response(octets, media_type="application/octet-stream", headers={"X-Keryx-Isole": isole})
    return app


def test_m7_contenu_d_une_piece_lu_avec_une_borne(banc):
    limite = banc.console.state.settings.max_attachment_bytes
    with TestClient(_portail_au_gros_fichier(b"a" * 1000)) as http:
        assert synchro._lire_fichier(http, {}, "s1", banc.console.state.settings) == b"a" * 1000
    with TestClient(_portail_au_gros_fichier(b"a" * (limite + 2 * 1024 * 1024))) as http:
        with pytest.raises(HTTPException) as exc:
            synchro._lire_fichier(http, {}, "s1", banc.console.state.settings)
    assert exc.value.status_code == 413


class FichierRemplace(TestClient):
    """Portail compromis : le fichier rendu pour une saisie n'est pas celui que le client a déposé."""
    faux = None

    def stream(self, method, url, **k):
        if url.endswith("/fichier"):
            return TestClient(FichierRemplace.faux).stream(method, url)
        return super().stream(method, url, **k)


def test_m7_un_depot_isole_demesure_est_refuse_sans_etre_ouvert(banc, alert):
    _depot(banc, alert)
    mdp = banc.console.state.settings.quarantine_password
    FichierRemplace.faux = _portail_au_gros_fichier(_archive(mdp, 200 * 1024 * 1024), isole="1")
    banc.ouvrir = lambda _p: FichierRemplace(banc.sync, base_url="https://10.30.0.11:8443")
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 1, r
    marque = banc.db.scalars(select(SaisieRejouee)).one()
    assert marque.etat == "refusee" and "volumineux" in marque.motif
    assert banc.db.scalars(select(Attachment)).all() == []


# ------------------------------------------------------------------------------------------------ F19
@pytest.mark.parametrize("champ, valeur", [("description", "x" * 5001), ("description", "ab"), ("method", "y" * 501),
                                           ("description", 12), ("collected_at", "hier")])
def test_f19_le_rejeu_d_un_depot_repasse_les_bornes_du_formulaire(banc, alert, champ, valeur):
    """Un portail compromis présente un dépôt dont la description ou la méthode sort des bornes du formulaire : la
    console le refuse, comme l'API l'aurait refusé (422), et n'enregistre aucune pièce."""
    _depot(banc, alert)
    s = banc.pdb.scalars(select(Saisie)).one()
    s.params = {**s.params, champ: valeur}
    banc.pdb.commit()
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 1, r
    marque = banc.db.scalars(select(SaisieRejouee)).one()
    assert marque.etat == "refusee", marque.etat
    assert banc.db.scalars(select(Attachment)).all() == []


def test_f19_un_commentaire_mal_forme_est_refuse_sans_bloquer_la_file(banc, alert):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = banc.activer()
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Premier.</p>"}).status_code == 201
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Second.</p>"}).status_code == 201
    s = banc.pdb.scalars(select(Saisie).order_by(Saisie.seq)).first()
    s.params = {"body_html": ["pas", "du", "texte"]}
    banc.pdb.commit()
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 2, r
    assert sorted(m.etat for m in banc.db.scalars(select(SaisieRejouee))) == ["appliquee", "refusee"]
    assert [x for x in banc.db.scalars(select(Comment)) if "Second" in x.body_html]


# ------------------------------------------------------------------------------------------------ M10
def _compose(*fichiers) -> dict:
    """Services et réseaux du kit, fichiers fusionnés comme le fait « docker compose » pour ces deux rubriques."""
    import yaml
    services, reseaux = {}, {}
    for f in fichiers:
        doc = yaml.safe_load((RACINE / "deploy" / "docker" / f).read_text())
        for nom, s in (doc.get("services") or {}).items():
            cible = services.setdefault(nom, {})
            for cle, v in s.items():
                if cle == "networks" and cle in cible:
                    cible[cle] = {**cible[cle], **v}
                elif cle == "ports" and cle in cible:
                    cible[cle] = [*cible[cle], *v]
                else:
                    cible[cle] = v
        for nom, r in (doc.get("networks") or {}).items():
            reseaux[nom] = {**reseaux.get(nom, {}), **(r or {})}
    return {"services": services, "networks": reseaux}


def test_m10_sur_un_portail_keryx_n_est_que_sur_des_reseaux_internes():
    """Le conteneur keryx d'un portail n'a aucune route de sortie : tous ses réseaux sont internes, sans condition, et
    il ne publie aucun port. Seul le relais est sur le réseau non interne qui publie le port de synchronisation."""
    kit = _compose("docker-compose.yml", "docker-compose.portail.yml")
    keryx, relais, reseaux = kit["services"]["keryx"], kit["services"]["relais-synchro"], kit["networks"]
    assert "ports" not in keryx
    for nom in keryx["networks"]:
        assert reseaux[nom].get("internal") is True, f"keryx est sur le réseau {nom}, qui n'est pas interne sans condition"
    assert set(relais["networks"]) == {"synchro-entree", "synchro-relais"}
    assert not reseaux["synchro-entree"].get("internal") and reseaux["synchro-relais"]["internal"] is True
    assert "synchro-relais" in keryx["networks"] and "synchro-entree" not in keryx["networks"]
    # Personne d'autre que le relais sur le réseau publié, et rien d'autre que keryx et lui sur le réseau du relais.
    for nom, s in kit["services"].items():
        if nom != "relais-synchro":
            assert "synchro-entree" not in (s.get("networks") or {}), nom
        if nom not in ("relais-synchro", "keryx"):
            assert "synchro-relais" not in (s.get("networks") or {}), nom
    assert any(str(p).endswith(":8443") for p in relais["ports"])


def test_m10_le_relais_est_durci_comme_les_autres_services_et_ne_detient_rien():
    import yaml
    base = (RACINE / "deploy" / "docker" / "docker-compose.yml").read_text()
    relais = _compose("docker-compose.portail.yml")["services"]["relais-synchro"]
    assert relais["cap_drop"] == ["ALL"] and relais["security_opt"] == ["no-new-privileges:true"]
    assert relais["read_only"] is True and relais["user"] == "10001:10001"
    assert relais["mem_limit"] and relais["memswap_limit"] and relais["cpus"] and relais["pids_limit"]
    assert relais["command"] == ["python", "-m", "keryx.relais"]
    # Aucun volume de données : le seul montage est un tmpfs posé sur /data, que l'image déclare en volume.
    assert relais["volumes"] == [{"type": "tmpfs", "target": "/data", "tmpfs": {"size": 65536}}]
    assert "env_file" not in relais and "privileged" not in relais and "tmpfs" not in relais
    assert set(relais["environment"]) == {"KERYX_RELAIS_CIBLE", "KERYX_RELAIS_PORT", "PYTHONDONTWRITEBYTECODE"}
    assert relais["environment"]["KERYX_RELAIS_CIBLE"] == "keryx:8443"
    # Même image que le service keryx : le numéro de version par défaut suit celui du kit.
    assert relais["image"] == yaml.safe_load(base)["x-image-keryx"]["image"]
    assert relais["build"] == yaml.safe_load(base)["x-image-keryx"]["build"]


def test_m10_la_documentation_decrit_le_relais():
    portail = (RACINE / "deploy" / "docker" / "docker-compose.portail.yml").read_text()
    assert "depends_on" not in portail and "profiles:" not in portail
    doc = (RACINE / "docs" / "deploiement-portail.md").read_text()
    assert "relais-synchro" in doc and "synchro-relais" in doc and "DOCKER-USER" in doc


# ------------------------------------------------------------------------------------------------ relais
async def _echo(lecteur, ecrivain):
    while True:
        d = await lecteur.read(65536)
        if not d:
            break
        ecrivain.write(d[::-1] if d.startswith(b"inverse:") else d)
        await ecrivain.drain()
    ecrivain.close()


def _avec_relais(essai, **reglages):
    """Lance une cible (écho), un relais vers elle, puis l'essai (coroutine recevant le relais, son port et la liste
    des connexions vues par la cible)."""
    import asyncio

    from keryx import relais

    async def tout():
        vues = []

        async def cible(lecteur, ecrivain):
            vues.append(1)
            await _echo(lecteur, ecrivain)
        srv = await asyncio.start_server(cible, "127.0.0.1", 0)
        r = relais.Relais("127.0.0.1", srv.sockets[0].getsockname()[1], **reglages)
        front = await r.demarrer("127.0.0.1", 0)
        try:
            return await asyncio.wait_for(essai(r, front.sockets[0].getsockname()[1], vues), 30)
        finally:
            front.close()
            srv.close()
            await front.wait_closed()
    return asyncio.run(tout())


def test_relais_recopie_les_octets_dans_les_deux_sens():
    import asyncio

    async def essai(r, port, vues):
        lecteur, ecrivain = await asyncio.open_connection("127.0.0.1", port)
        gros = os.urandom(3 * 1024 * 1024)                 # plus que les tampons : l'écriture attend le destinataire
        ecrivain.write(gros)
        await ecrivain.drain()
        ecrivain.write_eof()
        recu = await lecteur.read(-1)
        ecrivain.close()
        return recu == gros, len(vues)
    assert _avec_relais(essai) == (True, 1)


def test_relais_ne_joint_la_cible_qu_au_premier_octet():
    """Une connexion ouverte puis fermée sans rien envoyer (contrôle de santé, balayage de ports) n'atteint pas Keryx ;
    une connexion muette est fermée au bout du délai."""
    import asyncio

    async def essai(r, port, vues):
        _l, e = await asyncio.open_connection("127.0.0.1", port)
        e.close()
        await e.wait_closed()
        lecteur, e2 = await asyncio.open_connection("127.0.0.1", port)
        fin = await asyncio.wait_for(lecteur.read(1), 5)      # fermée par le relais, sans un octet
        e2.close()
        await asyncio.sleep(0.1)
        return fin, len(vues), r.en_cours
    assert _avec_relais(essai, premier_octet_s=0.3) == (b"", 0, 0)


def test_relais_borne_les_connexions_simultanees_et_ferme_les_inactives():
    import asyncio

    async def essai(r, port, vues):
        ouvertes = []
        for _ in range(2):
            lecteur, e = await asyncio.open_connection("127.0.0.1", port)
            e.write(b"x")
            assert await lecteur.read(1) == b"x"
            ouvertes.append((lecteur, e))
        l3, e3 = await asyncio.open_connection("127.0.0.1", port)
        try:
            refus = await asyncio.wait_for(l3.read(1), 5)      # troisième connexion : fermée aussitôt
        except ConnectionError:
            refus = b""
        e3.close()
        en_cours = r.en_cours
        fins = [await asyncio.wait_for(lecteur.read(1), 5) for lecteur, _ in ouvertes]    # inactives : fermées
        for _, e in ouvertes:
            e.close()
        await asyncio.sleep(0.1)
        return refus, en_cours, fins, r.en_cours, r.refusees
    assert _avec_relais(essai, max_connexions=2, inactivite_s=0.5) == (b"", 2, [b"", b""], 0, 1)


def test_relais_cible_injoignable_la_connexion_est_fermee():
    import asyncio
    import socket

    from keryx import relais

    async def essai():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        libre = s.getsockname()[1]
        s.close()
        r = relais.Relais("127.0.0.1", libre)
        front = await r.demarrer("127.0.0.1", 0)
        lecteur, e = await asyncio.open_connection("127.0.0.1", front.sockets[0].getsockname()[1])
        e.write(b"bonjour")
        fin = await asyncio.wait_for(lecteur.read(1), 10)
        e.close()
        front.close()
        return fin, r.en_cours
    assert asyncio.run(essai()) == (b"", 0)


@pytest.mark.parametrize("valeur, attendu", [("keryx:8443", ("keryx", 8443)), ("10.0.0.2:1", ("10.0.0.2", 1)),
                                             ("keryx", None), ("keryx:0", None), ("keryx:99999", None), (":8443", None),
                                             ("ke ryx:8443", None), ("keryx:84a3", None), ("", None)])
def test_relais_lecture_de_la_cible(valeur, attendu):
    from keryx import relais
    if attendu is None:
        with pytest.raises(ValueError):
            relais.lire_cible(valeur)
    else:
        assert relais.lire_cible(valeur) == attendu


def test_relais_ne_charge_que_la_bibliotheque_standard():
    """Le relais est exposé au réseau : il ne charge ni l'application ni ses dépendances."""
    import subprocess
    import sys
    code = ("import sys, keryx.relais; "
            "print(sorted(m for m in sys.modules if m.split('.')[0] in "
            "('fastapi', 'sqlalchemy', 'pydantic', 'httpx', 'cryptography', 'uvicorn') or m.startswith('keryx.')))")
    sortie = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=RACINE, check=True).stdout
    assert sortie.strip() == "['keryx.relais']"
