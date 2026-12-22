"""Export syslog du journal d'audit : échecs comptés et visibles, IPv4 et IPv6, lignes bornées.

Constats C1, C4, C7 et C12 de l'audit du 22/12/2026 (lot « Dire vrai et voir », correctif 0.16.1) :
l'export reste en UDP sans garantie (RFC 5426), mais il ne ment plus sur son état.
[RFC 5424 §6.1, RFC 5426 §3.2, ASVS 5.0 16.3.4]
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

import pytest

from keryx import audit
from keryx.api import create_app
from keryx.models import AuditEntry

from .conftest import login
from .fake_syslog import RecepteurUdp, ipv6_disponible, port_libre

BLOC = re.compile(r'\[keryx@32473 seq="(\d+)" actor="((?:[^"\\]|\\.)*)" action="([^"]*)" object="((?:[^"\\]|\\.)*)" hash="([0-9a-f]{64})"\]')


def entree(seq=1, details=None, actor="analyste", object_id="ACME-1"):
    return AuditEntry(seq=seq, ts="2026-12-22T10:00:00.000Z", actor=actor, action="ticket.description",
                      object_type="ticket", object_id=object_id, details=details or {},
                      prev_hash="0" * 64, hash=f"{seq:064x}")


def message(ligne: str) -> dict:
    return json.loads(ligne[BLOC.search(ligne).end() + 1:])


@pytest.fixture
def recepteur():
    with RecepteurUdp() as r:
        yield r


# ---------------------------------------------------------------- envoi réel sur la boucle locale
def test_export_recu_et_etat_a_jour(settings, db, recepteur):
    app = create_app(dataclasses.replace(settings, syslog_host="127.0.0.1", syslog_port=recepteur.port))
    assert audit.etat_export(app.state.export_audit)["etat"] == "configuré, aucun envoi depuis le démarrage"
    adm = _connexion_admin(app, db)
    lignes = recepteur.attendre(lambda ligne: 'action="auth.' in ligne)
    assert all(ligne.startswith("<110>1 ") and BLOC.search(ligne) for ligne in lignes)
    s = adm.get("/api/v1/admin/system").json()
    assert s["syslog"] == "à jour"
    ex = s["audit_export"]
    assert ex["protocole"] == "udp" and ex["livraison_garantie"] is False
    assert ex["destination"] == f"127.0.0.1:{recepteur.port}" and ex["max_octets"] == 1024
    assert ex["echecs"] == 0 and ex["derniere_erreur"] is None and ex["envois"] >= 1
    premier = ex["dernier_succes"]
    assert premier and premier.endswith("Z")
    # Le dernier succès avance avec les envois suivants.
    time.sleep(0.01)
    assert adm.post("/api/v1/auth/logout").status_code < 300
    recepteur.attendre(lambda ligne: 'action="auth.logout"' in ligne)
    apres = app.state.export_audit.etat()
    assert apres["envois"] > ex["envois"] and apres["dernier_succes"] > premier
    # Chaque entrée de la base envoyée par l'API a le même sceau que la ligne reçue.
    sceaux = {int(BLOC.search(ligne).group(1)): BLOC.search(ligne).group(5) for ligne in recepteur.lignes()}
    db.rollback()
    for e in db.query(AuditEntry).filter(AuditEntry.seq.in_(list(sceaux))):
        assert sceaux[e.seq] == e.hash


def _connexion_admin(app, db):
    """Un compte Admin créé directement en base (hors API), puis une connexion complète par l'API."""
    from keryx import security
    from keryx.models import User
    from .conftest import PASSWORD
    u = User(username="admin", display_name="admin", role="admin", password_hash=security.hash_password(PASSWORD),
             totp_secret="", recovery_codes=[], tenants=[])
    db.add(u); db.flush()
    u.totp_secret = app.state.box.encrypt(security.new_totp_secret(), f"totp:{u.id}")
    db.commit()
    return login(app, db, "admin")


def test_export_non_configure(app, db, world):
    s = login(app, db, "admin").get("/api/v1/admin/system").json()
    assert s["syslog"] == "non configuré"
    assert s["audit_export"]["etat"] == "non configuré" and s["audit_export"]["destination"] is None


@pytest.mark.skipif(not ipv6_disponible(), reason="boucle locale IPv6 indisponible sur cette machine")
def test_ipv6_litterale_acceptee():
    with RecepteurUdp(socket.AF_INET6) as r:
        export = audit.ExportSyslog("::1", r.port, "keryx-test")
        assert export.destination == f"[::1]:{r.port}"
        assert export.envoyer(entree(7)) is True
        lignes = r.attendre(lambda ligne: 'seq="7"' in ligne)
        assert lignes[0].startswith("<110>1 2026-12-22T10:00:00.000Z keryx-test keryx - AUDIT [keryx@32473 ")
        assert export.etat()["etat"] == "à jour" and export.etat()["echecs"] == 0


def test_ipv4_litterale_sans_resolveur(recepteur, monkeypatch):
    """Une adresse littérale ne dépend d'aucun résolveur de noms, et la socket est réutilisée."""
    vrai = socket.getaddrinfo
    appels = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: (appels.append(a), vrai(*a, **k))[1])
    export = audit.ExportSyslog("127.0.0.1", recepteur.port)
    for seq in range(1, 6):
        assert export.envoyer(entree(seq)) is True
    recepteur.attendre(lambda ligne: 'seq="5"' in ligne)
    assert len(appels) == 1 and len(recepteur.lignes()) == 5
    assert export.etat()["envois"] == 5


# ---------------------------------------------------------------- échecs : comptés, journalisés, visibles
def test_echec_compte_et_visible_dans_etat_du_systeme(settings, db, monkeypatch, caplog):
    vrai, appels = socket.getaddrinfo, []

    def resolveur(hote, *a, **k):
        if hote == "wazuh.invalid":
            appels.append(hote)
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return vrai(hote, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", resolveur)
    app = create_app(dataclasses.replace(settings, syslog_host="wazuh.invalid", syslog_port=514))
    with caplog.at_level(logging.INFO, logger="keryx.audit"):
        adm = _connexion_admin(app, db)       # la requête aboutit malgré l'échec de l'export
        s = adm.get("/api/v1/admin/system").json()
    assert s["syslog"] == "en échec"
    ex = s["audit_export"]
    assert ex["echecs"] >= 2 and ex["envois"] == 0 and ex["dernier_succes"] is None
    assert "gaierror" in ex["derniere_erreur"] and ex["derniere_erreur_at"].endswith("Z")
    assert ex["destination"] == "wazuh.invalid:514"
    # Résolveur interrogé une seule fois (échec gardé en mémoire), un seul message au journal applicatif.
    assert len(appels) == 1
    alertes = [r for r in caplog.records if r.name == "keryx.audit" and r.levelno == logging.WARNING]
    assert len(alertes) == 1 and "wazuh.invalid:514" in alertes[0].getMessage()


def test_journal_applicatif_au_plus_une_fois_par_minute(monkeypatch, caplog):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: (_ for _ in ()).throw(socket.gaierror(-2, "inconnu")))
    horloge = [1000.0]
    monkeypatch.setattr(audit.time, "monotonic", lambda: horloge[0])
    export = audit.ExportSyslog("wazuh.invalid", 514)
    with caplog.at_level(logging.WARNING, logger="keryx.audit"):
        for seq in range(1, 11):
            assert export.envoyer(entree(seq)) is False
        assert len(caplog.records) == 1
        horloge[0] += 61
        assert export.envoyer(entree(11)) is False
    assert len(caplog.records) == 2 and "10 entrée(s)" in caplog.records[1].getMessage()
    assert export.etat()["echecs"] == 11
    assert "ticket.description" not in caplog.text  # aucun contenu d'entrée dans le journal applicatif


def test_resolveur_muet_ne_bloque_pas_les_autres_fils(monkeypatch):
    """Un seul fil attend le résolveur ; les autres comptent un échec sans attendre (C7)."""
    entre, libere = threading.Event(), threading.Event()

    def muet(*a, **k):
        entre.set()
        libere.wait(10)
        raise socket.gaierror(socket.EAI_AGAIN, "délai dépassé")
    monkeypatch.setattr(socket, "getaddrinfo", muet)
    export = audit.ExportSyslog("wazuh.exemple.invalid", 514)
    fil = threading.Thread(target=export.envoyer, args=(entree(1),))
    fil.start()
    try:
        assert entre.wait(5)
        debut = time.monotonic()
        assert export.envoyer(entree(2)) is False
        assert time.monotonic() - debut < 1
        assert "résolution de nom en cours" in export.etat()["derniere_erreur"]
    finally:
        libere.set()
        fil.join(5)
    assert export.etat()["echecs"] == 2 and export.etat()["etat"] == "en échec"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="refus ICMP rapporté à l'envoi suivant : Linux")
def test_destination_fermee_puis_retablie():
    """Port sans récepteur : le refus est rapporté à l'envoi suivant, puis l'état revient avec le récepteur."""
    port = port_libre()
    export = audit.ExportSyslog("127.0.0.1", port)
    resultats = []
    for seq in range(1, 30):
        resultats.append(export.envoyer(entree(seq)))
        if resultats[-1] is False:
            break
        time.sleep(0.02)
    assert resultats[-1] is False, "aucun refus rapporté"
    etat = export.etat()
    assert etat["etat"] == "en échec" and etat["echecs"] >= 1 and "ConnectionRefusedError" in etat["derniere_erreur"]
    with RecepteurUdp(port=port) as r:
        for seq in range(100, 130):
            if export.envoyer(entree(seq)):
                break
            time.sleep(0.02)
        else:
            raise AssertionError("l'export ne se rétablit pas")
        r.attendre(lambda ligne, seq=seq: f'seq="{seq}"' in ligne)
        etat = export.etat()
        assert etat["etat"] == "à jour" and etat["dernier_succes"] >= etat["derniere_erreur_at"]


# ---------------------------------------------------------------- borne de taille
@pytest.mark.parametrize("texte", ["x" * 20000, "\U0001F512" * 20000, "é\n\"]" * 5000])
def test_ligne_bornee_bloc_intact_empreinte_exacte(recepteur, texte):
    e = entree(42, {"field": "description", "previous": texte}, actor='ana"lyste]', object_id="ACME-7")
    complete = audit.to_syslog(e, "keryx-test")
    assert len(complete.encode()) > 20000
    export = audit.ExportSyslog("127.0.0.1", recepteur.port, "keryx-test")
    assert export.envoyer(e) is True
    ligne = recepteur.attendre(lambda ligne: 'seq="42"' in ligne)[0]
    assert len(ligne.encode()) <= 1024
    assert ligne == audit.to_syslog(e, "keryx-test", max_octets=1024)
    # En-tête et bloc structuré identiques à ceux de la ligne complète.
    fin = BLOC.search(complete).end()
    assert ligne[:fin] == complete[:fin]
    assert BLOC.search(ligne).group(1, 3, 4, 5) == ("42", "ticket.description", "ACME-7", e.hash)
    canonique = json.dumps(e.details, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert ligne[fin + 1:] == ('{"tronque":true,"octets":%d,"details_sha256":"%s"}'
                               % (len(canonique), hashlib.sha256(canonique).hexdigest()))
    assert message(ligne) == {"tronque": True, "octets": len(canonique),
                              "details_sha256": hashlib.sha256(canonique).hexdigest()}
    assert export.etat()["tronquees"] == 1


def test_ligne_courte_inchangee():
    e = entree(3, {"from": "nouveau", "to": "en_evaluation"})
    assert audit.to_syslog(e, "keryx", max_octets=1024) == audit.to_syslog(e, "keryx")
    assert audit.to_syslog(e, "keryx").endswith('"] {"from":"nouveau","to":"en_evaluation"}')


@pytest.mark.parametrize("borne", [480, 600, 1024, 2048])
def test_aucune_ligne_ne_depasse_la_borne(borne):
    """Même avec un acteur et un objet démesurés : le numéro et le sceau restent, la borne prime."""
    cas = [
        entree(1, {"a": "b" * 5000}),
        entree(2, {"a": "\U0001F512" * 70000}),
        entree(3, {"a": 1}, actor="\U0001F512" * 120, object_id="é]\"\\" * 400),
        entree(4, {"a": "b" * 5000}, actor="\n" * 120, object_id="\x01" * 300),
    ]
    for e in cas:
        ligne = audit.to_syslog(e, "keryx-test", max_octets=borne)
        assert len(ligne.encode("utf-8")) <= borne
        m = BLOC.search(ligne)
        assert m and m.group(1) == str(e.seq) and m.group(5) == e.hash and "\n" not in ligne
        if len(audit.to_syslog(e, "keryx-test").encode()) > borne:
            assert message(ligne)["tronque"] is True


def test_borne_ramenee_aux_limites():
    assert audit.ExportSyslog("127.0.0.1", 514, max_octets=10).max_octets == 480      # RFC 5424 §6.1
    assert audit.ExportSyslog("127.0.0.1", 514, max_octets=10**6).max_octets == 65507  # datagramme UDP
    assert audit.ExportSyslog("127.0.0.1", 514).max_octets == 1024


def test_reglage_max_octets(monkeypatch, settings):
    from keryx.config import Settings
    monkeypatch.setenv("KERYX_SYSLOG_MAX_OCTETS", "2048")
    assert Settings(secret_key=settings.secret_key).syslog_max_octets == 2048
    monkeypatch.delenv("KERYX_SYSLOG_MAX_OCTETS")
    assert Settings(secret_key=settings.secret_key).syslog_max_octets == 1024
