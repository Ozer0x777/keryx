"""Export syslog du journal d'audit : exportateur à curseur, transports UDP, TCP et TLS, détails masqués.

Constats 1 à 3 de l'audit de la 0.16.0 (C1 à C5 du rapport sur le journal), ADR-0041 décision 1, complément du
23/12/2026 de l'ADR-0007 : la tâche relit la table après le curseur, donc toute entrée validée finit exportée quel
que soit son écrivain, avec rattrapage après une panne.
[PDIS IV.3.9.c, IV.3.9.k ; RFC 5424 §6.1 ; RFC 5425 §4.2, §4.3 ; RFC 5426 §3.2 ; RFC 6587 §3.4 ; ASVS 5.0 16.3.4, 16.4.3]
"""
import dataclasses
import hashlib
import json
import logging
import re
import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from keryx import audit, cli, export_audit
from keryx.api import create_app
from keryx.config import Settings
from keryx.db import make_engine
from keryx.models import AuditEntry, AuditExport, AuditPortail, Tenant

from .conftest import PASSWORD, SECRET_KEY, login
from .fake_syslog import RecepteurFlux, RecepteurUdp, ipv6_disponible, port_libre

BLOC = re.compile(r'\[keryx@32473 seq="(\d+)" actor="((?:[^"\\]|\\.)*)" action="([^"]*)" object="((?:[^"\\]|\\.)*)" hash="([0-9a-f]{64})"((?: [a-z]+="[^"]*")*)\]')
SECRET = "mot de passe du serveur : hunter2"      # contenu de ticket qui ne doit pas sortir quand les détails sont masqués


def entree(seq=1, details=None, actor="analyste", object_id="ACME-1"):
    return AuditEntry(seq=seq, ts="2026-12-22T10:00:00.000Z", actor=actor, action="ticket.description",
                      object_type="ticket", object_id=object_id, details=details or {},
                      prev_hash="0" * 64, hash=f"{seq:064x}")


def message(ligne: str) -> dict:
    return json.loads(ligne[BLOC.search(ligne).end() + 1:])


def numeros(lignes) -> list[int]:
    return [int(BLOC.search(ligne).group(1)) for ligne in lignes]


def empreinte(details: dict) -> str:
    return hashlib.sha256(json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def ecrire(db, n=1, action="test.entree", details=None):
    """Écrit n entrées au journal hors de l'API, comme le font la ligne de commande et les tâches de fond.

    La session des tests ouvre ses transactions par un BEGIN simple : sous SQLite, si une tâche de fond démarrée par
    le test écrit (bail, curseur) entre la lecture et l'écriture, l'écriture est refusée (« database is locked »).
    L'application ouvre les siennes en BEGIN IMMEDIATE et n'y est pas exposée ; ici, on annule et on recommence."""
    for essai in range(5):
        try:
            for i in range(n):
                audit.record(db, "tache", action, "ticket", f"ACME-{i + 1}", None,
                             details if details is not None else {"i": i})
            db.commit()
            return
        except sa.exc.OperationalError as exc:
            db.rollback()
            if "locked" not in str(exc) or essai == 4:
                raise
            time.sleep(0.2)


def curseur(db, cible="console"):
    db.rollback()
    c = db.get(AuditExport, cible)
    if c is not None:
        db.refresh(c)
    return c


@pytest.fixture
def recepteur():
    with RecepteurUdp() as r:
        yield r


@pytest.fixture
def monter(settings, app):
    """Application avec export syslog ; sans intervalle de relève par défaut : le test lance les cycles lui-même."""
    montees = []

    def _monter(r=None, **reglages):
        if r is not None:
            reglages = {"syslog_host": getattr(r, "hote", "127.0.0.1"), "syslog_port": r.port, **reglages}
        a = create_app(dataclasses.replace(settings, **{"syslog_poll_s": 0, **reglages}))
        montees.append(a)
        return a.state.export_audit
    yield _monter
    for a in montees:
        if a.state.export_audit is not None:
            a.state.export_audit.arreter()


def _admin(app, db):
    """Un compte Admin créé directement en base (hors API), puis une connexion complète par l'API."""
    from keryx import security
    from keryx.models import User
    u = User(username="admin", display_name="admin", role="admin", password_hash=security.hash_password(PASSWORD),
             totp_secret="", recovery_codes=[], tenants=[])
    db.add(u); db.flush()
    u.totp_secret = app.state.box.encrypt(security.new_totp_secret(), f"totp:{u.id}")
    db.commit()
    return login(app, db, "admin")


# ---------------------------------------------------------------- curseur
def test_curseur_ordre_et_aucun_renvoi(db, recepteur, monter):
    ex = monter(recepteur)
    ecrire(db, 5)
    assert ex.cycle() is True
    lignes = recepteur.attendre(lambda ligne: 'seq="5"' in ligne)
    assert numeros(lignes) == [1, 2, 3, 4, 5]
    assert all(ligne.startswith("<110>1 ") and BLOC.search(ligne) for ligne in lignes)
    c = curseur(db)
    assert c.seq_exporte == 5 and c.exporte_at is not None
    # Chaque ligne reçue porte le sceau de l'entrée en base.
    sceaux = {e.seq: e.hash for e in db.query(AuditEntry)}
    assert {int(m.group(1)): m.group(5) for m in map(BLOC.search, lignes)} == sceaux
    # Rien à envoyer : un second cycle n'émet rien.
    assert ex.cycle() is True
    time.sleep(0.05)
    assert len(recepteur.lignes()) == 5
    ecrire(db, 2)
    assert ex.cycle() is True
    assert numeros(recepteur.attendre(lambda ligne: 'seq="7"' in ligne)) == [1, 2, 3, 4, 5, 6, 7]
    assert curseur(db).seq_exporte == 7


def test_lots_successifs(db, recepteur, monter, monkeypatch):
    monkeypatch.setattr(export_audit.Exportateur, "LOT", 4)
    ex = monter(recepteur)
    ecrire(db, 11)
    assert ex.cycle() is True
    assert numeros(recepteur.attendre(lambda ligne: 'seq="11"' in ligne)) == list(range(1, 12))
    assert curseur(db).seq_exporte == 11


def test_entree_annulee_jamais_exportee(db, recepteur, monter):
    """Une entrée écrite puis annulée n'existe pas dans la table : elle ne peut plus partir (constat C8)."""
    ex = monter(recepteur)
    audit.record(db, "tache", "test.annulee", None, None, None, {})
    db.rollback()
    ecrire(db, 1, action="test.validee")
    assert ex.cycle() is True
    lignes = recepteur.attendre(lambda ligne: 'action="test.validee"' in ligne)
    assert numeros(lignes) == [1] and "test.annulee" not in "".join(lignes)


# ---------------------------------------------------------------- panne et rattrapage
def test_rattrapage_apres_panne(db, monter, caplog):
    port = port_libre(type_=socket.SOCK_STREAM)        # personne n'écoute : récepteur en panne
    ex = monter(syslog_host="127.0.0.1", syslog_port=port, syslog_transport="tcp")
    ecrire(db, 50)
    with caplog.at_level(logging.INFO, logger="keryx.audit"):
        assert ex.cycle() is False
        assert ex.cycle() is False
    c = curseur(db)
    assert c.seq_exporte == 0 and c.exporte_at is None          # le curseur n'avance pas sans envoi accepté
    assert c.echecs == 2 and "ConnectionRefusedError" in c.derniere_erreur and c.derniere_erreur_at is not None
    etat = export_audit.etat(ex, db)
    assert etat["etat"] == "en échec" and etat["retard"] == 50 and etat["curseur"] == 0 and etat["tete"] == 50
    assert etat["dernier_succes"] is None and "ConnectionRefusedError" in etat["derniere_erreur"]
    # Un seul message au journal applicatif (au plus un par minute), sans contenu d'entrée.
    alertes = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(alertes) == 1 and f"127.0.0.1:{port}" in alertes[0].getMessage() and "test.entree" not in caplog.text
    # Le récepteur revient : tout part, dans l'ordre, sans trou.
    with RecepteurFlux(port=port) as r:
        assert ex.cycle() is True
        assert numeros(r.attendre(lambda ligne: 'seq="50"' in ligne)) == list(range(1, 51))
        assert r.erreurs == []
    assert curseur(db).seq_exporte == 50
    etat = export_audit.etat(ex, db)
    assert etat["etat"] == "à jour" and etat["retard"] == 0 and etat["echecs"] == 2
    assert etat["dernier_succes"] >= etat["derniere_erreur_at"]


def test_coupure_puis_reprise_sans_trou(db, monter):
    """Le récepteur ferme la connexion entre deux envois : ce qui était parti juste avant est renvoyé (au moins une
    fois), la suite arrive, le curseur finit sur la tête."""
    with RecepteurFlux() as r:
        ex = monter(r, syslog_transport="tcp")
        ecrire(db, 3)
        assert ex.cycle() is True
        r.attendre(lambda ligne: 'seq="3"' in ligne)
        r.couper()
        ecrire(db, 3)
        fin = time.monotonic() + 5
        while not (ex.cycle() and curseur(db).seq_exporte == 6) and time.monotonic() < fin:
            time.sleep(0.05)
        recus = numeros(r.attendre(lambda ligne: 'seq="6"' in ligne))
        assert sorted(set(recus)) == [1, 2, 3, 4, 5, 6]
        assert recus[:3] == [1, 2, 3] and recus[-6:] == [1, 2, 3, 4, 5, 6]     # doublons bornés, ordre gardé
        assert r.connexions == 2 and curseur(db).seq_exporte == 6


def test_panne_au_milieu_d_un_lot(db, monter, monkeypatch):
    """L'envoi échoue après deux entrées : le curseur reste sur la dernière acceptée, la suite repart de là."""
    with RecepteurFlux() as r:
        ex = monter(r, syslog_transport="tcp")
        ecrire(db, 5)
        vrai, compte = ex.transport.emettre, []

        def emettre(donnees):
            if len(compte) == 2:
                compte.append(0)
                ex.transport.fermer()
                raise ConnectionResetError("coupure simulée")
            compte.append(1)
            vrai(donnees)
        monkeypatch.setattr(ex.transport, "emettre", emettre)
        assert ex.cycle() is False
        assert curseur(db).seq_exporte == 2
        assert ex.cycle() is True
        recus = numeros(r.attendre(lambda ligne: 'seq="5"' in ligne))
        # Le récepteur lit les deux connexions en parallèle : l'ordre entre elles n'est pas garanti (machine chargée),
        # celui des cinq entrées renvoyées par la seconde l'est.
        assert sorted(set(recus)) == [1, 2, 3, 4, 5]
        assert any(recus[i:i + 5] == [1, 2, 3, 4, 5] for i in range(len(recus)))
        assert curseur(db).seq_exporte == 5


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="refus ICMP rapporté à l'envoi suivant : Linux")
def test_udp_destination_fermee_puis_rattrapage(db, monter):
    """UDP vers un port sans récepteur : le refus arrive à l'envoi suivant. Au retour du récepteur, les entrées
    remises au réseau pendant la panne sont renvoyées avec celles qui attendaient."""
    port = port_libre()
    ex = monter(syslog_host="127.0.0.1", syslog_port=port)
    ecrire(db, 20)
    resultats = []
    for _ in range(10):
        resultats.append(ex.cycle())
        time.sleep(0.02)
    assert False in resultats, "aucun refus rapporté"
    assert "ConnectionRefusedError" in export_audit.etat(ex, db)["derniere_erreur"]
    with RecepteurUdp(port=port) as r:
        fin = time.monotonic() + 5
        while not (ex.cycle() and curseur(db).seq_exporte == 20) and time.monotonic() < fin:
            time.sleep(0.02)
        r.attendre(lambda ligne: 'seq="20"' in ligne)
        assert sorted(set(numeros(r.lignes()))) == list(range(1, 21))
        assert export_audit.etat(ex, db)["etat"] == "à jour"


def test_journal_applicatif_au_plus_une_fois_par_minute(db, monter, monkeypatch, caplog):
    ex = monter(syslog_host="127.0.0.1", syslog_port=port_libre(type_=socket.SOCK_STREAM), syslog_transport="tcp")
    ecrire(db, 1, details={"previous": SECRET})
    horloge = [1000.0]
    monkeypatch.setattr(export_audit.time, "monotonic", lambda: horloge[0])
    with caplog.at_level(logging.WARNING, logger="keryx.audit"):
        for _ in range(10):
            assert ex.cycle() is False
        assert len(caplog.records) == 1
        horloge[0] += 61
        assert ex.cycle() is False
    assert len(caplog.records) == 2 and "10 essai(s)" in caplog.records[1].getMessage()
    assert curseur(db).echecs == 11
    assert "hunter2" not in caplog.text and "test.entree" not in caplog.text


# ---------------------------------------------------------------- tous les écrivains
def test_entree_de_la_ligne_de_commande_exportee_par_l_api(settings, app, db, monkeypatch, capsys):
    """keryx add-user écrit au journal sans rien envoyer et sans démarrer de tâche ; l'API rattrape à son démarrage."""
    with RecepteurFlux() as r:
        monkeypatch.setenv("KERYX_DATABASE_URL", settings.database_url)
        monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
        monkeypatch.setenv("KERYX_SYSLOG_HOST", "127.0.0.1")
        monkeypatch.setenv("KERYX_SYSLOG_PORT", str(r.port))
        monkeypatch.setenv("KERYX_SYSLOG_TRANSPORT", "tcp")
        monkeypatch.setenv("KERYX_SYSLOG_POLL_S", "1")
        monkeypatch.setenv("KERYX_NEW_PASSWORD", PASSWORD)
        avant = set(threading.enumerate())
        assert cli.main(["add-user", "admin-cli", "Admin créé en ligne de commande", "admin", "--activation"]) == 0
        capsys.readouterr()
        assert "export-audit" not in {t.name for t in threading.enumerate() if t not in avant}
        time.sleep(0.1)
        assert r.lignes() == [] and r.connexions == 0
        api = create_app(dataclasses.replace(settings, syslog_host="127.0.0.1", syslog_port=r.port,
                                             syslog_transport="tcp", syslog_poll_s=1))
        api.state.taches.demarrer()         # ce que fait le cycle de vie de l'API (mode « api »)
        try:
            lignes = r.attendre(lambda ligne: 'action="user.create"' in ligne, delai=5)
            m = BLOC.search(next(ligne for ligne in lignes if 'action="user.create"' in ligne))
            from keryx.models import User
            assert m.group(4) == db.query(User).filter_by(username="admin-cli").one().id
            # Une tâche de fond écrit au journal sans passer par une requête : exportée à la relève suivante.
            ecrire(db, 1, action="notification.send")
            r.attendre(lambda ligne: 'action="notification.send"' in ligne, delai=5)
            # Une requête de l'API réveille la tâche sans attendre la relève.
            _admin(api, db)
            lignes = r.attendre(lambda ligne: 'action="auth.' in ligne, delai=5)
            assert numeros(lignes) == sorted(numeros(lignes))
        finally:
            api.state.taches.arreter()
            api.state.export_audit.arreter()


# ---------------------------------------------------------------- journal des portails
def test_journal_des_portails_exporte(db, recepteur, monter):
    acme = Tenant(key="ACME", name="ACME Industrie")
    db.add(acme); db.flush()

    def ligne_portail(generation, seq, verifie=True):
        return AuditPortail(tenant_id=acme.id, generation=generation, seq=seq, ts="2026-12-22T10:00:00.000Z",
                            actor="client_acme", action="auth.login_failed", object_type="user", object_id="u1",
                            details={"ip": "203.0.113.9"}, prev_hash="0" * 64, hash=f"{generation * 100 + seq:064x}",
                            verifie=verifie)
    db.add_all([ligne_portail(1, 1), ligne_portail(1, 2, verifie=False), ligne_portail(2, 1)])
    db.commit()
    ex = monter(recepteur)
    assert export_audit.etat(ex, db)["retard_portails"] == 3
    assert ex.cycle() is True
    lignes = recepteur.attendre(lambda ligne: 'origine="portail:ACME:2"' in ligne)
    portail = [BLOC.search(ligne) for ligne in lignes if "origine=" in ligne]
    assert [(m.group(1), m.group(3), m.group(6)) for m in portail] == [
        ("1", "auth.login_failed", ' origine="portail:ACME:1" verifie="oui"'),
        ("2", "auth.login_failed", ' origine="portail:ACME:1" verifie="non"'),
        ("1", "auth.login_failed", ' origine="portail:ACME:2" verifie="oui"')]
    assert "203.0.113.9" not in "".join(lignes)                 # détails masqués, pour les portails aussi
    assert curseur(db, f"portail:{acme.id}:1").seq_exporte == 2 and curseur(db, f"portail:{acme.id}:2").seq_exporte == 1
    assert export_audit.etat(ex, db)["retard"] == 0
    # Un curseur par portail et par installation : seule la nouvelle ligne part.
    db.add(ligne_portail(2, 2)); db.commit()
    assert ex.cycle() is True
    recepteur.attendre(lambda ligne: 'seq="2"' in ligne and 'origine="portail:ACME:2"' in ligne)
    assert len([ligne for ligne in recepteur.lignes() if "origine=" in ligne]) == 4


# ---------------------------------------------------------------- transports
@pytest.mark.parametrize("cadrage", ["octets", "lf"])
def test_tcp_cadrage(db, monter, cadrage):
    with RecepteurFlux(cadrage=cadrage) as r:
        ex = monter(r, syslog_transport="tcp", syslog_cadrage=cadrage)
        audit.record(db, "analyste é\U0001F512", "ticket.comment", "ticket", "ACME-1", None, {"texte": "ligne 1\nligne 2"})
        ecrire(db, 2)
        assert ex.cycle() is True
        lignes = r.attendre(lambda ligne: 'seq="3"' in ligne)
        assert numeros(lignes) == [1, 2, 3] and r.erreurs == [] and r.connexions == 1
        assert 'actor="analyste é\U0001F512"' in lignes[0] and "\n" not in lignes[0]
        etat = export_audit.etat(ex, db)
        assert etat["protocole"] == "tcp" and etat["destination"] == f"127.0.0.1:{r.port}" and etat["envois"] == 3


def test_tls_certificat_verifie(db, monter, tmp_path):
    with RecepteurFlux(tls=tmp_path) as r:
        ex = monter(r, syslog_transport="tls", syslog_ca=r.ca)
        ecrire(db, 3)
        assert ex.cycle() is True
        assert numeros(r.attendre(lambda ligne: 'seq="3"' in ligne)) == [1, 2, 3]
        assert r.erreurs == [] and r.versions and all(v in ("TLSv1.2", "TLSv1.3") for v in r.versions)
        assert export_audit.etat(ex, db)["protocole"] == "tls"
        # La connexion est gardée ouverte d'un cycle à l'autre.
        ecrire(db, 1)
        assert ex.cycle() is True
        r.attendre(lambda ligne: 'seq="4"' in ligne)
        assert r.connexions == 1


def test_tls_autorite_inconnue_refusee(db, monter, tmp_path):
    """Sans l'autorité du récepteur, le certificat est refusé : rien ne part, le curseur ne bouge pas."""
    with RecepteurFlux(tls=tmp_path) as r:
        ex = monter(r, syslog_transport="tls")                   # autorités du système : celle du test n'y est pas
        ecrire(db, 2)
        assert ex.cycle() is False
        time.sleep(0.1)
        assert r.messages == [] and curseur(db).seq_exporte == 0
        etat = export_audit.etat(ex, db)
        assert etat["etat"] == "en échec" and "CERTIFICATE_VERIFY_FAILED" in etat["derniere_erreur"]


def test_tls_autre_autorite_refusee(db, monter, tmp_path):
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir()
    from .fake_indexer import make_pki
    make_pki(str(tmp_path / "b"))                                # une autre autorité que celle du récepteur
    with RecepteurFlux(tls=tmp_path / "a") as r:
        ex = monter(r, syslog_transport="tls", syslog_ca=str(tmp_path / "b" / "ca.pem"))
        ecrire(db, 1)
        assert ex.cycle() is False
        assert r.messages == [] and "CERTIFICATE_VERIFY_FAILED" in curseur(db).derniere_erreur


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="127.0.0.2 n'est sur la boucle locale que sous Linux")
def test_tls_nom_d_hote_verifie(db, monter, tmp_path):
    """Certificat valable pour 127.0.0.1 et localhost, récepteur joint par 127.0.0.2 : refusé."""
    with RecepteurFlux(tls=tmp_path, hote="127.0.0.2") as r:
        ex = monter(r, syslog_transport="tls", syslog_ca=r.ca)
        ecrire(db, 1)
        assert ex.cycle() is False
        assert r.messages == [] and curseur(db).seq_exporte == 0
        assert "mismatch" in curseur(db).derniere_erreur or "doesn't match" in curseur(db).derniere_erreur


def test_tls_serveur_sans_tls_refuse(db, monter):
    """Transport tls vers un récepteur qui ne parle pas TLS : aucune entrée ne part en clair."""
    with RecepteurFlux() as r:
        ex = monter(r, syslog_transport="tls")
        ecrire(db, 1, details={"previous": SECRET})
        ex.transport.delai_s = 0.5
        assert ex.cycle() is False
        assert not any(b"hunter2" in m or b"test.entree" in m for m in r.messages)
        assert curseur(db).seq_exporte == 0


@pytest.mark.skipif(not ipv6_disponible(), reason="boucle locale IPv6 indisponible sur cette machine")
def test_ipv6_litterale_acceptee(db, monter):
    with RecepteurUdp(socket.AF_INET6) as r:
        ex = monter(syslog_host="::1", syslog_port=r.port, hostname="keryx-test")
        assert ex.destination == f"[::1]:{r.port}"
        ecrire(db, 1)
        assert ex.cycle() is True
        lignes = r.attendre(lambda ligne: 'seq="1"' in ligne)
        assert re.match(r"<110>1 \S+Z keryx-test keryx - AUDIT \[keryx@32473 ", lignes[0])


def test_udp_adresse_litterale_sans_resolveur_repete(db, recepteur, monter, monkeypatch):
    """Une seule résolution et une seule socket pour tous les envois."""
    vrai, appels = socket.getaddrinfo, []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: (appels.append(a), vrai(*a, **k))[1])
    ex = monter(recepteur)
    ecrire(db, 5)
    assert ex.cycle() is True
    recepteur.attendre(lambda ligne: 'seq="5"' in ligne)
    assert len([a for a in appels if a[0] == "127.0.0.1"]) == 1


# ---------------------------------------------------------------- détails masqués par défaut
def test_details_masques_par_defaut(db, recepteur, monter):
    details = {"field": "description", "previous": SECRET}
    ex = monter(recepteur)
    assert ex.details == "masques"
    audit.record(db, "analyste", "ticket.description", "ticket", "ACME-7", None, details)
    db.commit()
    assert ex.cycle() is True
    ligne = recepteur.attendre(lambda ligne: 'seq="1"' in ligne)[0]
    assert "hunter2" not in ligne and "previous" not in ligne and '"field"' not in ligne
    m = BLOC.search(ligne)
    e = db.query(AuditEntry).one()
    assert m.group(1, 2, 3, 4, 5) == ("1", "analyste", "ticket.description", "ACME-7", e.hash)
    assert message(ligne) == {"details_sha256": empreinte(details)}
    etat = export_audit.etat(ex, db)
    assert etat["details"] == "masques" and etat["tronquees"] == 0


def test_details_complets_en_tls(db, monter, tmp_path):
    details = {"field": "description", "previous": SECRET}
    with RecepteurFlux(tls=tmp_path) as r:
        ex = monter(r, syslog_transport="tls", syslog_ca=r.ca, syslog_details="complets")
        ecrire(db, 1, details=details)
        ecrire(db, 1, details={"previous": "x" * 5000})
        assert ex.cycle() is True
        lignes = r.attendre(lambda ligne: 'seq="2"' in ligne)
        assert message(lignes[0]) == details
        assert message(lignes[1])["tronque"] is True and len(lignes[1].encode()) <= 1024
        assert export_audit.etat(ex, db)["tronquees"] == 1


@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_details_complets_refuses_sans_tls(settings, transport):
    with pytest.raises(RuntimeError) as refus:
        create_app(dataclasses.replace(settings, syslog_host="127.0.0.1", syslog_transport=transport,
                                       syslog_details="complets", syslog_poll_s=0))
    texte = str(refus.value)
    assert "KERYX_SYSLOG_DETAILS=complets" in texte and "KERYX_SYSLOG_TRANSPORT=tls" in texte and transport in texte


def test_reglages_refuses_au_demarrage(settings, tmp_path):
    def refus(**reglages):
        with pytest.raises(RuntimeError) as r:
            create_app(dataclasses.replace(settings, syslog_poll_s=0, **reglages))
        return str(r.value)
    assert "KERYX_SYSLOG_TRANSPORT" in refus(syslog_transport="relp")
    assert "KERYX_SYSLOG_DETAILS" in refus(syslog_details="tout")
    assert "KERYX_SYSLOG_CADRAGE" in refus(syslog_cadrage="crlf")
    assert "introuvable" in refus(syslog_host="127.0.0.1", syslog_transport="tls", syslog_ca=str(tmp_path / "absent.pem"))
    (tmp_path / "vide.pem").write_text("pas un certificat")
    assert "inutilisable" in refus(syslog_host="127.0.0.1", syslog_transport="tls", syslog_ca=str(tmp_path / "vide.pem"))
    assert "KERYX_SYSLOG_CA" in refus(syslog_host="127.0.0.1", syslog_transport="tcp", syslog_ca=str(tmp_path / "vide.pem"))
    # Sans destination, rien ne part : « complets » seul n'empêche pas le démarrage.
    assert create_app(dataclasses.replace(settings, syslog_details="complets")).state.export_audit is None


def test_reglages_lus_dans_l_environnement(monkeypatch, settings):
    for nom in ("KERYX_SYSLOG_TRANSPORT", "KERYX_SYSLOG_DETAILS", "KERYX_SYSLOG_PORT", "KERYX_SYSLOG_CA",
                "KERYX_SYSLOG_CADRAGE", "KERYX_SYSLOG_POLL_S", "KERYX_SYSLOG_MAX_OCTETS"):
        monkeypatch.delenv(nom, raising=False)
    s = Settings(secret_key=settings.secret_key)
    assert (s.syslog_transport, s.syslog_details, s.syslog_port, s.syslog_ca, s.syslog_cadrage, s.syslog_poll_s,
            s.syslog_max_octets) == ("udp", "masques", 514, None, "octets", 2, 1024)
    monkeypatch.setenv("KERYX_SYSLOG_TRANSPORT", "TLS")
    monkeypatch.setenv("KERYX_SYSLOG_DETAILS", "complets")
    monkeypatch.setenv("KERYX_SYSLOG_CA", "/etc/keryx/confiance/syslog-ca.pem")
    monkeypatch.setenv("KERYX_SYSLOG_MAX_OCTETS", "2048")
    s = Settings(secret_key=settings.secret_key)
    assert (s.syslog_transport, s.syslog_details, s.syslog_port, s.syslog_ca, s.syslog_max_octets) == (
        "tls", "complets", 6514, "/etc/keryx/confiance/syslog-ca.pem", 2048)      # RFC 5425 §4.1 : port 6514
    monkeypatch.setenv("KERYX_SYSLOG_PORT", "10514")
    assert Settings(secret_key=settings.secret_key).syslog_port == 10514


# ---------------------------------------------------------------- État du système
def test_etat_du_systeme(settings, app, db, recepteur, monkeypatch):
    api = create_app(dataclasses.replace(settings, syslog_host="127.0.0.1", syslog_port=recepteur.port, syslog_poll_s=0))
    ex = api.state.export_audit
    adm = _admin(api, db)
    s = adm.get("/api/v1/admin/system").json()
    assert s["syslog"] == "à jour"                              # des entrées attendent, depuis quelques instants
    etat = s["audit_export"]
    assert etat["retard"] >= 1 and etat["curseur"] == 0 and etat["tete"] >= 1 and etat["tache"] is False
    assert etat["retard_depuis"].endswith("Z") and etat["dernier_succes"] is None
    assert etat["protocole"] == "udp" and etat["livraison_garantie"] is False and etat["rattrapage"] is True
    assert etat["destination"] == f"127.0.0.1:{recepteur.port}" and etat["max_octets"] == 1024
    # Personne n'exporte (aucune tâche dans ce processus) : passé le seuil, l'état devient « en retard ».
    monkeypatch.setattr(export_audit.Exportateur, "RETARD_S", 0)
    time.sleep(0.01)
    s = adm.get("/api/v1/admin/system").json()
    assert s["syslog"] == "en retard" and s["audit_export"]["retard"] >= 1
    assert ex.cycle() is True
    recepteur.attendre(lambda ligne: 'action="auth.' in ligne)
    s = adm.get("/api/v1/admin/system").json()
    assert s["syslog"] == "à jour" and s["audit_export"]["dernier_succes"].endswith("Z")
    assert s["audit_export"]["envois"] >= 1 and s["audit_export"]["echecs"] == 0


def test_export_non_configure(app, db, world):
    s = login(app, db, "admin").get("/api/v1/admin/system").json()
    assert s["syslog"] == "non configuré"
    assert s["audit_export"]["etat"] == "non configuré" and s["audit_export"]["destination"] is None
    assert s["audit_export"]["retard"] == 0


# ---------------------------------------------------------------- migration
def test_migration_curseur_sur_la_tete(tmp_path, monkeypatch):
    """0041 : le curseur de chaque journal part de sa dernière entrée, l'historique n'est pas renvoyé."""
    racine = Path(__file__).parents[1]
    url = f"sqlite:///{tmp_path}/migre.db"
    monkeypatch.setenv("KERYX_DATABASE_URL", url)
    cfg = Config(str(racine / "alembic.ini"))
    cfg.set_main_option("script_location", str(racine / "migrations"))
    command.upgrade(cfg, "0039")
    engine = make_engine(url)
    with engine.begin() as conn:
        for seq in (1, 2, 3):
            conn.execute(sa.text("INSERT INTO audit_log (seq, ts, actor, action, details, prev_hash, hash) "
                                 "VALUES (:s, '2026-12-22T10:00:00.000Z', 'a', 'x', '{}', 'p', 'h')"), {"s": seq})
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        assert conn.execute(sa.text("SELECT cible, seq_exporte, echecs FROM audit_export")).all() == [("console", 3, 0)]
    command.downgrade(cfg, "0039")
    with engine.connect() as conn:
        assert "audit_export" not in sa.inspect(conn).get_table_names()
    # Base vide : aucun curseur, l'export partira de la première entrée.
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        assert conn.execute(sa.text("SELECT count(*) FROM audit_export")).scalar() == 0
    engine.dispose()


# ---------------------------------------------------------------- borne de taille
@pytest.mark.parametrize("texte", ["x" * 20000, "\U0001F512" * 20000, "é\n\"]" * 5000])
def test_ligne_bornee_bloc_intact_empreinte_exacte(texte):
    e = entree(42, {"field": "description", "previous": texte}, actor='ana"lyste]', object_id="ACME-7")
    complete = audit.to_syslog(e, "keryx-test")
    assert len(complete.encode()) > 20000
    ligne = audit.to_syslog(e, "keryx-test", max_octets=1024)
    assert len(ligne.encode()) <= 1024
    # En-tête et bloc structuré identiques à ceux de la ligne complète.
    fin = BLOC.search(complete).end()
    assert ligne[:fin] == complete[:fin]
    assert BLOC.search(ligne).group(1, 3, 4, 5) == ("42", "ticket.description", "ACME-7", e.hash)
    canonique = json.dumps(e.details, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert message(ligne) == {"tronque": True, "octets": len(canonique),
                              "details_sha256": hashlib.sha256(canonique).hexdigest()}
    # Masquée, la même entrée porte la même empreinte et le même bloc.
    masquee = audit.to_syslog(e, "keryx-test", max_octets=1024, masquer=True)
    assert masquee[:fin] == complete[:fin] and message(masquee) == {"details_sha256": hashlib.sha256(canonique).hexdigest()}


def test_ligne_courte_inchangee():
    e = entree(3, {"from": "nouveau", "to": "en_evaluation"})
    assert audit.to_syslog(e, "keryx", max_octets=1024) == audit.to_syslog(e, "keryx")
    assert audit.to_syslog(e, "keryx").endswith('"] {"from":"nouveau","to":"en_evaluation"}')


@pytest.mark.parametrize("borne", [480, 600, 1024, 2048])
@pytest.mark.parametrize("masquer", [False, True])
def test_aucune_ligne_ne_depasse_la_borne(borne, masquer):
    """Même avec un acteur et un objet démesurés : le numéro et le sceau restent, la borne prime."""
    cas = [
        entree(1, {"a": "b" * 5000}),
        entree(2, {"a": "\U0001F512" * 70000}),
        entree(3, {"a": 1}, actor="\U0001F512" * 120, object_id="é]\"\\" * 400),
        entree(4, {"a": "b" * 5000}, actor="\n" * 120, object_id="\x01" * 300),
    ]
    for e in cas:
        ligne = audit.to_syslog(e, "keryx-test", max_octets=borne, masquer=masquer)
        assert len(ligne.encode("utf-8")) <= borne
        m = BLOC.search(ligne)
        assert m and m.group(1) == str(e.seq) and m.group(5) == e.hash and "\n" not in ligne
        if masquer:
            assert "details_sha256" in ligne and "bbbb" not in ligne
        elif len(audit.to_syslog(e, "keryx-test").encode()) > borne:
            assert message(ligne)["tronque"] is True


def test_borne_ramenee_aux_limites(monter):
    assert monter(syslog_host="127.0.0.1", syslog_max_octets=10).max_octets == 480        # RFC 5424 §6.1
    assert monter(syslog_host="127.0.0.1", syslog_max_octets=10**6).max_octets == 65507   # datagramme UDP
    assert monter(syslog_host="127.0.0.1").max_octets == 1024
