"""Rejeu idempotent des saisies du portail (ADR-0041, version 0.17.0) : le portail présente une saisie tant qu'il n'a
pas reçu son accusé. Si l'accusé se perd ou si deux synchronisations se croisent, la console ne rejoue pas la saisie
une seconde fois : ni commentaire, ni pièce, ni action en double, et la même réponse est rendue.
[PDIS IV.2.3.l ; IV.3.8.d ; OWASP ASVS 5.0.0 2.3.3, 15.4.2]"""
import io

import httpx
import pytest
from sqlalchemy import func, select

from keryx import synchro
from keryx.models import Attachment, AuditEntry, Comment, Notification, Saisie, SaisieRejouee, Tenant, Ticket, TicketEvent

from .conftest import ALERT_SSH_BRUTEFORCE, ingest, login
from .test_portail_synchro import REG, Banc, _base_portail, zip_bytes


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


def _accuse_perdu(monkeypatch):
    """Le rejeu est validé dans la console, puis l'envoi vers le portail échoue une fois : l'accusé n'arrive pas."""
    vrai = synchro.pousser

    def perdu(*a, **k):
        monkeypatch.setattr(synchro, "pousser", vrai)
        raise httpx.ReadTimeout("accusé perdu")
    monkeypatch.setattr(synchro, "pousser", perdu)


def _compte(db, modele, *cond):
    db.rollback()
    return db.scalar(select(func.count()).select_from(modele).where(*cond))


def _audits(db, action):
    return _compte(db, AuditEntry, AuditEntry.action == action)


def test_accuse_perdu_le_commentaire_n_est_pas_double(banc, alert, monkeypatch):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = banc.activer()
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Vu, nous agissons.</p>"}).status_code == 201
    _accuse_perdu(monkeypatch)
    r = banc.cycle()
    assert not r["ok"] and "délai" in r["erreur"]
    assert _compte(banc.db, Comment) == 1                                   # rejoué et validé dans la console
    assert banc.pdb.scalars(select(Saisie)).one().etat == "en_attente"     # le portail n'en sait rien
    marque = banc.db.scalars(select(SaisieRejouee)).one()
    assert marque.etat == "appliquee" and marque.saisie_id == banc.pdb.scalars(select(Saisie)).one().id
    # Le portail présente de nouveau la saisie : elle n'est pas rejouée, l'accusé d'origine est rendu.
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 1
    assert _compte(banc.db, Comment) == 1 and _audits(banc.db, "portail.saisie") == 1
    assert _audits(banc.db, "ticket.comment") == 1 and _compte(banc.db, SaisieRejouee) == 1
    assert banc.pdb.scalars(select(Saisie)).one().etat == "appliquee"
    fiche = c.get("/api/v1/tickets/ACME-1").json()
    assert sum("nous agissons" in x["body_html"] for x in fiche["comments"]) == 1
    assert not any(e["action"] == "saisie_refusee" for e in fiche["events"])
    # Cycles suivants : plus rien à rapatrier.
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 0 and _compte(banc.db, Comment) == 1


def test_accuse_perdu_ni_piece_ni_action_en_double(banc, alert, monkeypatch):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    a = login(banc.console, banc.db, "analyst_acme")
    a.post("/api/v1/tickets/ACME-1/assign", json={"username": "analyst_acme"})
    a.post("/api/v1/tickets/ACME-1/actions-client", json={"libelle": "Changer le mot de passe root"})
    a.post("/api/v1/tickets/ACME-1/mesures", json={"type": "endiguement", "libelle": "Couper le SSH depuis Internet"})
    c = banc.activer()
    fiche = c.get("/api/v1/tickets/ACME-1").json()
    action, mesure = fiche["actions_client"][0]["id"], fiche["mesures"][0]["id"]
    assert c.post("/api/v1/tickets/ACME-1/etat-client", json={"etat": "en_cours"}).status_code == 200
    assert c.patch(f"/api/v1/tickets/ACME-1/actions-client/{action}", json={"etat": "faite"}).status_code == 200
    assert c.patch(f"/api/v1/tickets/ACME-1/mesures/{mesure}", json={"etat": "acceptee"}).status_code == 200
    r = c.post("/api/v1/tickets/ACME-1/attachments", data=REG, files={"file": ("journal.zip", zip_bytes(), "application/zip")})
    assert r.status_code == 201, r.text
    _accuse_perdu(monkeypatch)
    assert not banc.cycle()["ok"]
    t = banc.db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()

    def releve():
        banc.db.rollback()
        par_action = dict(banc.db.execute(select(TicketEvent.action, func.count()).where(TicketEvent.ticket_id == t.id)
                                          .group_by(TicketEvent.action)).all())
        return (_compte(banc.db, Attachment, Attachment.ticket_id == t.id), par_action,
                _audits(banc.db, "portail.saisie"), _compte(banc.db, SaisieRejouee))
    avant = releve()
    assert avant[0] == 1 and avant[2] == 4 and avant[3] == 4
    assert {"etat_client", "action_client_maj", "mesure_acceptee", "piece_jointe"} <= set(avant[1])
    piece = banc.db.scalars(select(Attachment).where(Attachment.ticket_id == t.id)).one()
    assert banc.db.scalars(select(SaisieRejouee).where(SaisieRejouee.objet_id == piece.id)).one().etat == "appliquee"
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 4
    apres = releve()
    assert apres[0] == 1 and apres[2:] == avant[2:]                           # ni pièce ni entrée en double
    assert all(apres[1][k] == avant[1][k] for k in ("etat_client", "action_client_maj", "mesure_acceptee", "piece_jointe"))
    assert "saisie_refusee" not in apres[1]              # aucun refus d'un changement d'état présenté deux fois
    assert all(s.etat == "appliquee" for s in banc.pdb.scalars(select(Saisie)))


def test_accuse_perdu_le_refus_rendu_est_le_meme(banc, alert, monkeypatch):
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = banc.activer()
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Encore une remarque.</p>"}).status_code == 201
    t = banc.db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    t.status = "faux_positif"                           # clos entre-temps dans la console : le commentaire est refusé
    banc.db.commit()
    _accuse_perdu(monkeypatch)
    assert not banc.cycle()["ok"]
    marque = banc.db.scalars(select(SaisieRejouee)).one()
    assert marque.etat == "refusee" and marque.motif
    # Le ticket est rouvert avant le second cycle : la saisie reste refusée, avec le motif déjà rendu.
    t = banc.db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    t.status = "en_evaluation"
    banc.db.commit()
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 1
    assert _compte(banc.db, Comment) == 0 and _audits(banc.db, "portail.saisie_refusee") == 1
    assert _compte(banc.db, TicketEvent, TicketEvent.action == "saisie_refusee") == 1
    s = banc.pdb.scalars(select(Saisie)).one()
    assert s.etat == "refusee" and s.motif == marque.motif


def test_image_deja_rejouee_garde_son_lien_dans_le_commentaire_suivant(banc, alert, monkeypatch):
    from PIL import Image
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = banc.activer()
    buf = io.BytesIO()
    Image.new("RGB", (8, 8), (200, 30, 30)).save(buf, "PNG")
    r = c.post("/api/v1/tickets/ACME-1/attachments", data={**REG, "embedded": "true"},
               files={"file": ("capture.png", buf.getvalue(), "image/png")})
    assert r.status_code == 201, r.text
    provisoire = r.json()["id"]
    _accuse_perdu(monkeypatch)
    assert not banc.cycle()["ok"]                      # l'image est rejouée dans la console, l'accusé se perd
    html = f'<p>Voici l\'écran : <img src="/api/v1/attachments/{provisoire}/content"></p>'
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": html}).status_code == 201
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 2
    t = banc.db.scalars(select(Ticket).where(Ticket.ref == "ACME-1")).one()
    image = banc.db.scalars(select(Attachment).where(Attachment.ticket_id == t.id)).one()      # une seule image
    corps = banc.db.scalars(select(Comment).where(Comment.ticket_id == t.id)).one().body_html
    assert f"/api/v1/attachments/{image.id}/content" in corps and provisoire not in corps


def test_deux_synchronisations_croisees_la_contrainte_unique_arrete_le_doublon(banc, alert, monkeypatch):
    """Course : la vérification préalable ne voit rien (l'autre synchronisation n'avait pas encore validé son rejeu),
    l'inscription se heurte à la clé unique. Le rejeu n'a pas lieu et la réponse de l'autre est rendue."""
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = banc.activer()
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Vu, nous agissons.</p>"}).status_code == 201
    _accuse_perdu(monkeypatch)
    assert not banc.cycle()["ok"]
    assert _compte(banc.db, Comment) == 1
    vrai, appels = synchro._deja_rejouee, []

    def aveugle(db, tenant_id, saisie_id):
        appels.append(saisie_id)
        return None if len(appels) == 1 else vrai(db, tenant_id, saisie_id)
    monkeypatch.setattr(synchro, "_deja_rejouee", aveugle)
    r = banc.cycle()
    assert r["ok"] and r["saisies"] == 1 and len(appels) == 2
    assert _compte(banc.db, Comment) == 1 and _audits(banc.db, "portail.saisie") == 1
    assert banc.pdb.scalars(select(Saisie)).one().etat == "appliquee"


def test_liberation_des_notifications_une_seule_fois(banc, alert):
    acme = banc.db.get(Tenant, banc.world["tenants"]["ACME"].id)
    acme.contact_emails = ["rssi@acme.example"]
    banc.db.commit()
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    n = banc.db.scalars(select(Notification).where(Notification.recipient == "rssi@acme.example")).one()
    assert n.status == "attente_portail"
    factory, cs = banc.console.state.SessionLocal, banc.console.state.settings
    assert synchro.liberer_notifications(factory, cs, {n.ticket_id}) == [n.id]
    assert synchro.liberer_notifications(factory, cs, {n.ticket_id}) == []        # déjà libérée par l'autre cycle
    banc.db.rollback()
    banc.db.refresh(n)
    assert n.status == "non_envoye_smtp_absent" and n.portail == "recu"
    assert _audits(banc.db, "notification.send") == 1
    # Le registre du portail suit : le changement d'état part au cycle suivant, sans attendre la comparaison complète.
    assert banc.cycle(complet=False)["ok"]
    assert banc.pdb.get(Notification, n.id).status == "non_envoye_smtp_absent"


def test_destruction_du_client_retire_les_marques_de_rejeu(banc, alert):
    from keryx import restitution
    ingest(banc.console, banc.world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    c = banc.activer()
    assert c.post("/api/v1/tickets/ACME-1/comments", json={"body_html": "<p>Vu.</p>"}).status_code == 201
    assert banc.cycle()["ok"] and _compte(banc.db, SaisieRejouee) == 1
    acme = banc.db.get(Tenant, banc.world["tenants"]["ACME"].id)
    comptes = restitution.destroy_client(banc.db, banc.cs, acme, "admin", dry_run=False, sans_export=True)
    banc.db.commit()
    assert comptes["portail_saisies_rejouees"] == 1 and _compte(banc.db, SaisieRejouee) == 0
