"""Revue du 21/12/2026, constat 1 : l'archive de restitution ne remet au client que ce qu'il voit déjà dans l'API et
sur son portail. Elle est construite à partir de la projection client (`keryx/projection.py`) ; les colonnes du ticket
réservées à l'équipe, les pièces non visibles, les recherches VirusTotal, la chaîne de possession, les notifications
d'astreinte, le registre de crise et les modèles n'y sont pas. La destruction, elle, compte toujours tout."""
import hashlib
import io
import json
import zipfile

from sqlalchemy import select

from keryx import audit, projection, restitution
from keryx.ids import utcnow
from keryx.models import Attachment, CrisisEntry, CustodyEvent, HashLookup, Notification, Template, Tenant, Ticket

from .conftest import ALERT_CRITICAL, ALERT_SSH_BRUTEFORCE, ingest, login
from .test_attachments import upload, zip_bytes

EMPREINTE_CHERCHEE = "c" * 64
# Marqueurs posés dans ce que le client ne voit pas : aucun ne doit se retrouver dans l'archive.
INTERNES = (b"BLOCPRIS", b"RETOURDEXPERIENCE", b"AXEISI", b"CHRONOLOGIEEQUIPE", b"MODEOPERATOIRE", b"PERIMETREEQUIPE",
            b"NOTEINTERNE", b"PIECEINTERNE", b"CONTENUINTERNE", b"DESCRIPTIONINTERNE", b"RESUMEVIRUSTOTAL",
            EMPREINTE_CHERCHEE.encode(), b"MOTIFDELEQUIPE", b"MOTIFTELECHARGEMENT", b"ALERTEASTREINTE", b"DECISIONDECRISE",
            b"MODELEEQUIPE", b"acquitted_by", b"astreinte_at", b"escalade_at", b"storage_name")


def _prepare(app, db, world, alert):
    """Un ticket d'ACME rempli des deux côtés : ce que le client voit, et ce qui reste à l'équipe."""
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    ingest(app, world["keys"]["DELTA"], alert(ALERT_CRITICAL))
    an, cl = login(app, db, "analyst_acme"), login(app, db, "client_acme")
    assert an.post(f"/api/v1/tickets/{ref}/comments", json={"body_html": "<p>NOTEINTERNE</p>"}).status_code == 201
    assert an.post(f"/api/v1/tickets/{ref}/comments",
                   json={"body_html": "<p>REPONSEVISIBLE</p>", "visible_client": True}).status_code == 201
    assert cl.post(f"/api/v1/tickets/{ref}/comments", json={"body_html": "<p>MESSAGEDUCLIENT</p>"}).status_code == 201
    r = upload(an, zip_bytes(content=b"CONTENUINTERNE"), name="PIECEINTERNE.zip", description="DESCRIPTIONINTERNE")
    assert r.status_code == 201 and r.json()["visible_client"] is False
    interne = r.json()["id"]
    r = upload(cl, zip_bytes(content=b"CONTENUDUCLIENT"), name="pieceduclient.zip")
    assert r.status_code == 201 and r.json()["visible_client"] is True
    visible = r.json()["id"]
    assert an.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation"}).status_code == 200
    db.rollback()
    t = db.scalars(select(Ticket).where(Ticket.ref == ref)).one()
    t.titre_client, t.resume_client = "TITREPOURLECLIENT", "RESUMEPOURLECLIENT"
    t.pris = {"comprehension": {"mode_operatoire": "BLOCPRIS"}}
    t.rex_html, t.isi = "<p>RETOURDEXPERIENCE</p>", {"axe": "AXEISI"}
    t.chronologie, t.mode_operatoire, t.perimetre = "CHRONOLOGIEEQUIPE", "MODEOPERATOIRE", "PERIMETREEQUIPE"
    t.compromission_initiale = t.astreinte_at = t.escalade_at = utcnow()
    db.add_all([
        HashLookup(ticket_id=t.id, tenant_id=t.tenant_id, hash=EMPREINTE_CHERCHEE, hash_type="sha256", source_type="saisie",
                   status="trouve", summary={"nom": "RESUMEVIRUSTOTAL"}, actor="analyst_acme"),
        CustodyEvent(attachment_id=visible, actor="analyst_acme", action="telechargement", reason="MOTIFDELEQUIPE"),
        Notification(tenant_id=t.tenant_id, ticket_id=t.id, channel="webhook", recipient="astreinte",
                     content="ALERTEASTREINTE", status="envoye", motif="astreinte"),
        Notification(tenant_id=t.tenant_id, ticket_id=t.id, channel="email", recipient="contact@client.example",
                     content="NOTIFICATIONAUCLIENT", status="envoye"),
        CrisisEntry(ticket_id=t.id, tenant_id=t.tenant_id, kind="decision", body="DECISIONDECRISE", created_by="manager"),
        Template(tenant_id=t.tenant_id, kind="commentaire", name="MODELEEQUIPE", body_html="<p>MODELEEQUIPE</p>",
                 created_by="manager"),
    ])
    # Entrées du journal d'audit que l'équipe produit sur ce que le client ne voit pas.
    audit.record(db, "analyst_acme", "ticket.virustotal_lookup_failed", "ticket", ref, t.tenant_id,
                 {"empreinte": EMPREINTE_CHERCHEE, "erreur": "delai"})
    audit.record(db, "analyst_acme", "attachment.download", "attachment", interne, t.tenant_id,
                 {"ticket": ref, "motif": "MOTIFTELECHARGEMENT"})
    audit.record(db, "analyst_acme", "attachment.download", "attachment", visible, t.tenant_id,
                 {"ticket": ref, "motif": "relecture de la pièce du client"})
    db.commit()
    return ref, interne, visible


def _archive(app, db):
    r = login(app, db, "manager").get("/api/v1/politique/ACME/export")
    assert r.status_code == 200, r.text
    return zipfile.ZipFile(io.BytesIO(r.content))


def test_archive_sans_donnees_reservees_a_l_equipe(app, db, world, alert):
    _prepare(app, db, world, alert)
    z = _archive(app, db)
    tout = b"".join(z.read(n) for n in z.namelist()) + "\n".join(z.namelist()).encode()
    for marqueur in INTERNES:
        assert marqueur not in tout, marqueur
    assert b"DELTA-" not in tout                                                     # cloisonnement inchangé
    # Fichiers qui n'ont pas d'équivalent visible du client : absents de l'archive.
    for nom in ("recherches-empreintes.json", "chaine-de-possession.json", "liens.json", "crise.json", "modeles.json"):
        assert nom not in z.namelist(), nom
    [t] = json.loads(z.read("tickets.json"))
    assert set(t) == set(projection.COLONNES["ticket"][1])                           # colonnes de la projection, rien d'autre
    for reserve in ("pris", "rex_html", "isi", "chronologie", "mode_operatoire", "perimetre", "compromission_initiale"):
        assert reserve not in t
    assert [p["filename"] for p in json.loads(z.read("pieces.json"))] == ["pieceduclient.zip"]
    notifs = json.loads(z.read("notifications.json"))                                # celles du client, sans motif d'équipe
    assert "NOTIFICATIONAUCLIENT" in [n["content"] for n in notifs] and all("motif" not in n for n in notifs)
    journal = json.loads(z.read("journal-audit.json"))
    assert not [e for e in journal if "virustotal" in e["action"]]


def test_archive_contient_ce_que_le_client_voit(app, db, world, alert):
    ref, interne, visible = _prepare(app, db, world, alert)
    z = _archive(app, db)
    [t] = json.loads(z.read("tickets.json"))
    assert (t["ref"], t["status"], t["titre_client"], t["resume_client"]) == (
        ref, "en_evaluation", "TITREPOURLECLIENT", "RESUMEPOURLECLIENT")
    # Même contenu que la fiche servie au rôle Client par l'API.
    fiche = login(app, db, "client_acme").get(f"/api/v1/tickets/{ref}", params={"complet": True}).json()
    coms = json.loads(z.read("commentaires.json"))
    assert sorted(c["body_html"] for c in coms) == sorted(c["body_html"] for c in fiche["comments"]) == [
        "<p>MESSAGEDUCLIENT</p>", "<p>REPONSEVISIBLE</p>"]
    evts = json.loads(z.read("evenements.json"))
    assert evts and all(e["visible_client"] for e in evts) and len(evts) == len(fiche["events"])
    [p] = json.loads(z.read("pieces.json"))
    assert p["id"] == visible == fiche["attachments"][0]["id"] and len(fiche["attachments"]) == 1
    # Le contenu de la pièce visible est joint ; celui de la pièce interne ne l'est pas.
    fichiers = [n for n in z.namelist() if n.startswith("pieces/")]
    assert fichiers == [f"pieces/{visible}-pieceduclient.zip"] and interne not in "".join(z.namelist())
    assert b"CONTENUDUCLIENT" in z.read(fichiers[0])
    # Hors projection mais au client : ses alertes brutes ; et le journal d'audit filtré, où la pièce visible reste.
    assert json.loads(z.read("alertes-brutes.json"))
    journal = json.loads(z.read("journal-audit.json"))
    assert {"ticket.create", "ticket.comment", "ticket.statut"} <= {e["action"] for e in journal}
    assert [e["object_id"] for e in journal if e["action"] == "attachment.download"] == [visible]
    assert any(c["display_name"] for c in json.loads(z.read("personnes.json")))      # auteurs nommés dans les commentaires
    manif = json.loads(z.read("manifeste.json"))
    assert manif["comptes"]["pieces.json"] == 1 and manif["comptes"]["commentaires.json"] == 2
    for nom, empreinte in manif["fichiers"].items():
        assert hashlib.sha256(z.read(nom)).hexdigest() == empreinte


def test_destruction_compte_toujours_tout(app, db, world, alert, settings):
    """L'archive est réduite, pas la destruction : les données réservées à l'équipe sont comptées puis détruites."""
    _prepare(app, db, world, alert)
    acme = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    restitution.export_bytes(db, settings, acme, "manager")
    db.commit()
    simu = restitution.destroy_client(db, settings, acme, "admin", dry_run=True)
    assert (simu["pieces"], simu["recherches_empreintes"], simu["crise"], simu["modeles"]) == (2, 1, 1, 1)
    notifs = db.scalars(select(Notification).where(Notification.tenant_id == acme.id)).all()
    assert simu["notifications"] == len(notifs) >= 2 and any(n.motif for n in notifs)   # astreinte comprise
    assert simu["chaine_de_possession"] >= 3 and simu["commentaires"] == 3
    restitution.destroy_client(db, settings, acme, "admin", dry_run=False)
    db.commit()
    for modele in (HashLookup, CustodyEvent, CrisisEntry, Attachment):
        assert not db.scalars(select(modele)).all()
