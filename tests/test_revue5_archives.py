"""Correctifs de la seconde revue du 21/12/2026 : budget de décompression cumulé par dépôt (archives imbriquées), limite
de débit des dépôts de pièces sans gêner le rejeu des saisies d'un portail, notification des seuls comptes du client du
ticket par une jointure en base."""
import dataclasses
import hashlib
import io
import zipfile

import pytest
from sqlalchemy import event, select

from keryx import attachments as att
from keryx import inbox, security, synchro
from keryx.api import create_app
from keryx.models import Attachment, InboxItem, Tenant, Ticket, User

from .conftest import ALERT_SSH_BRUTEFORCE, PASSWORD, ingest, login, session_de_test
from .test_attachments import REGISTRY

MO = 1024 * 1024


def _zip(entrees: dict, compression=zipfile.ZIP_STORED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as z:
        for nom, contenu in entrees.items():
            z.writestr(nom, contenu)
    return buf.getvalue()


def _zeros(taille: int) -> bytes:
    """Archive d'un seul fichier de zéros : quelques kilooctets pour plusieurs mégaoctets décompressés."""
    return _zip({"zeros.bin": b"\0" * taille}, zipfile.ZIP_DEFLATED)


@pytest.fixture
def compteur(monkeypatch):
    """Octets réellement décompressés par zipfile pendant le test."""
    lus = {"octets": 0}
    lire = zipfile.ZipExtFile.read

    def compter(self, n=-1):
        bloc = lire(self, n)
        lus["octets"] += len(bloc)
        return bloc
    monkeypatch.setattr(zipfile.ZipExtFile, "read", compter)
    return lus


@pytest.fixture
def ticket(app, world, alert):
    return ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]


def _deposer(c, ref, data, nom="preuve.zip"):
    return c.post(f"/api/v1/tickets/{ref}/attachments", data={**REGISTRY, "visible_client": "true"},
                  files={"file": (nom, data, "application/zip")})


# ------------------------------------------------------------------------------------------------ budget de décompression
def test_archives_imbriquees_dont_la_somme_depasse_le_budget(compteur):
    dedans = _zeros(9 * MO)                                       # sous le seuil du taux : passe seule
    assert len(dedans) < 20_000
    assert att.depassement_archive(dedans) is None and att.non_analysable(dedans, "fichier") is None
    assert compteur["octets"] == 9 * MO
    dehors = _zip({f"lot-{n:02d}.zip": dedans for n in range(15)})  # 15 x 9 Mo = 135 Mo, pour moins de 300 ko déposés
    assert len(dehors) < 300_000 and att.depassement_archive(dehors) is None
    compteur["octets"] = 0
    motif = att.non_analysable(dehors, "fichier")
    assert motif == "archive trop volumineuse une fois décompressée (dans « lot-11.zip »)"
    # Le travail reste borné par le budget du dépôt : la douzième archive est refusée sur ses tailles déclarées.
    assert 0 < compteur["octets"] <= att.MAX_DECOMPRESSE
    # Sans le cumul, la même pièce aurait fait décompresser 135 Mo et plus.
    assert 15 * 9 * MO > att.MAX_DECOMPRESSE


def test_budget_partage_sur_trois_niveaux(compteur, monkeypatch):
    monkeypatch.setattr(att, "MAX_DECOMPRESSE", 8 * MO)
    feuille = _zeros(1 * MO)
    milieu = _zip({f"m{n}.zip": feuille for n in range(3)})        # 3 Mo décompressés par archive intermédiaire
    assert att.non_analysable(milieu, "fichier") is None
    dehors = _zip({f"d{n}.zip": milieu for n in range(4)})         # 12 Mo au total, chaque niveau sous 8 Mo
    assert att.depassement_archive(dehors) is None
    compteur["octets"] = 0
    motif = att.non_analysable(dehors, "fichier")
    assert motif.startswith("archive trop volumineuse une fois décompressée (dans « m") and "(dans « d2.zip »)" in motif
    assert compteur["octets"] <= 8 * MO


def test_octets_reellement_lus_comptes_meme_si_les_tailles_declarees_mentent(monkeypatch):
    # Un répertoire central qui annoncerait moins que le contenu : le compte des octets lus arrête la lecture.
    budget = att.BudgetDecompression(octets=3 * MO)
    monkeypatch.setattr(budget, "annoncer", lambda infos: True)
    assert att.non_analysable(_zeros(9 * MO), "fichier", budget=budget) == "archive trop volumineuse une fois décompressée"
    assert 3 * MO < budget.lus <= 3 * MO + att.BLOC_LECTURE
    # Le nombre d'entrées est cumulé lui aussi.
    budget = att.BudgetDecompression(entrees=5)
    dedans = _zip({f"f{n}.txt": b"x" for n in range(3)})
    assert att.non_analysable(_zip({"a.zip": dedans, "b.zip": dedans}), "fichier", budget=budget).startswith(
        "archive trop volumineuse une fois décompressée (dans « b.zip »)")   # 2 + 3 + 3 entrées


def test_plafonds_coherents():
    assert att.MAX_DECOMPRESSE == 100 * MO
    assert att.SEUIL_TAUX < att.MAX_IMBRIQUEE < att.MAX_DECOMPRESSE
    assert att.MAX_DECOMPRESSE > 20 * MO                          # une archive de 20 Mo non compressée reste contrôlable


def test_archive_normale_acceptee_et_archive_endommagee_reconnue(app, db, world, ticket, compteur):
    normale = _zip({"auth.log": b"Nov 20 sshd failed\n" * 2000,
                    "captures.zip": _zip({"trame.txt": b"paquet " * 5000}, zipfile.ZIP_DEFLATED)}, zipfile.ZIP_DEFLATED)
    assert att.non_analysable(normale, "fichier") is None
    # Chaque entrée n'est décompressée qu'une fois (l'archive imbriquée : une fois comme entrée, puis son contenu).
    with zipfile.ZipFile(io.BytesIO(normale)) as z:
        attendu = sum(i.file_size for i in z.infolist()) + 7 * 5000
    assert compteur["octets"] == attendu
    abimee = bytearray(_zip({"a.txt": b"x" * 5000}))
    abimee[100:120] = b"\xff" * 20                                # contenu modifié : somme de contrôle fausse
    assert att.non_analysable(bytes(abimee), "fichier") == "archive endommagée"
    r = _deposer(login(app, db, "client_acme"), ticket, normale)
    assert r.status_code == 201 and r.json()["scan_status"] == "non_analyse", r.text


def test_depot_au_dela_du_budget_isole_et_motive(app, db, world, ticket, compteur):
    dehors = _zip({f"lot-{n:02d}.zip": _zeros(9 * MO) for n in range(15)})
    r = _deposer(login(app, db, "analyst_acme"), ticket, dehors, "lots.zip")
    assert r.status_code == 201, r.text
    assert r.json()["scan_status"] == "non_analysable"
    assert r.json()["scan_detail"].startswith("archive trop volumineuse une fois décompressée")
    assert compteur["octets"] <= att.MAX_DECOMPRESSE


# ------------------------------------------------------------------------------------------------ limite de débit des dépôts
@pytest.fixture
def app_limitee(settings):
    return create_app(dataclasses.replace(settings, depot_piece_user_limit=3))


def test_limite_de_debit_des_depots_par_utilisateur_et_rejeu_du_portail(app_limitee, db, world, alert, settings):
    app = app_limitee
    assert settings.depot_piece_user_limit == 30                  # valeur par défaut, large pour l'usage normal
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    client = login(app, db, "client_acme")
    piece = _zip({"journal.txt": b"lignes de journal"})
    assert [_deposer(client, ref, piece).status_code for _ in range(3)] == [201, 201, 201]
    r = _deposer(client, ref, piece)
    assert r.status_code == 429 and "Trop de dépôts de pièces" in r.json()["detail"], r.text
    # Un refus compte aussi peu qu'il coûte : rien n'est stocké ; la limite est par utilisateur.
    assert _deposer(login(app, db, "analyst_acme"), ref, piece).status_code == 201
    db.rollback()
    assert len(db.scalars(select(Attachment)).all()) == 4
    # Le rejeu d'une saisie du portail appelle la route directement : il n'est pas freiné, même limite atteinte.
    u = db.scalars(select(User).where(User.username == "client_acme")).one()
    t = db.scalars(select(Ticket).where(Ticket.ref == ref)).one()
    saisie = {"user_id": u.id, "ticket_id": t.id, "op": "piece",
              "params": {"sha256": hashlib.sha256(piece).hexdigest(), "filename": "journal.zip",
                         "description": REGISTRY["description"], "collected_at": REGISTRY["collected_at"],
                         "method": REGISTRY["method"]}}
    for _ in range(5):
        session = session_de_test(app.state.SessionLocal)
        try:
            vue = synchro.rejouer(app, session, saisie, piece)
        finally:
            session.close()
        assert vue["filename"] == "journal.zip"
    db.rollback()
    assert len(db.scalars(select(Attachment)).all()) == 9
    # Le rejeu n'a pas non plus rendu de jetons : le client reste limité sur la console.
    assert _deposer(client, ref, piece).status_code == 429


# ------------------------------------------------------------------------------------------------ notifications des clients
def test_prevenir_clients_ne_previent_que_les_comptes_du_client_du_ticket(app, db, world, ticket):
    acme = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    delta = db.scalars(select(Tenant).where(Tenant.key == "DELTA")).one()
    pw = security.hash_password(PASSWORD)
    for nom, clients, actif, prefs in [("client_deux", [acme, delta], True, {}), ("client_delta_seul", [delta], True, {}),
                                       ("client_parti", [acme], False, {}),
                                       ("client_muet", [acme], True, {"reponse_soc": False})]:
        db.add(User(username=nom, display_name=nom, email=f"{nom}@exemple.fr", role="client", password_hash=pw,
                    totp_secret="", recovery_codes=[], active=actif, notif_prefs=prefs, tenants=clients))
    db.commit()
    t = db.scalars(select(Ticket).where(Ticket.ref == ticket)).one()
    avant = {i.id for i in db.scalars(select(InboxItem))}
    requetes = []
    ecoute = lambda conn, cur, sql, *a: requetes.append(sql)  # noqa: E731
    event.listen(db.get_bind(), "before_cursor_execute", ecoute)
    try:
        inbox.prevenir_clients(db, t, "reponse_soc", actor="Analyste")
    finally:
        event.remove(db.get_bind(), "before_cursor_execute", ecoute)
    db.commit()
    nouveaux = [i for i in db.scalars(select(InboxItem)) if i.id not in avant]
    noms = sorted(db.get(User, i.user_id).username for i in nouveaux)
    assert noms == ["client_acme", "client_deux"]
    assert all(i.ticket_ref == ticket and i.kind == "reponse_soc" and i.actor == "Analyste" for i in nouveaux)
    # Le filtre est fait en base, par la table d'association : aucun compte d'un autre client n'est chargé.
    comptes = [q for q in requetes if "FROM users" in q]
    assert len(comptes) == 1 and "user_tenants" in comptes[0]
    assert not any("FROM tenants" in q for q in requetes)
