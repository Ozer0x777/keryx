"""Correctifs de la revue de la 0.19.0 : journal d'audit, son export syslog et son contrôle automatique.

M2 : un portail ne peut plus forger une ligne du flux syslog ; M3 : le rôle applicatif ne modifie ni ne supprime le
journal, et un socle écrit en base sans entrée scellée de reprise est ignoré ; M4 : après une coupure, l'export
repart du curseur confirmé ; F9 : une reprise n'est plus annulée par un passage du contrôle en cours.
[PDIS IV.3.9.c ; OWASP ASVS 5.0.0 16.4.1, 16.4.2 ; RFC 5424 §6]
"""
import base64
import dataclasses
import gc
import hashlib
import hmac
import json
import os
import socket
import struct
import threading
import time

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from keryx import audit, controle_audit, export_audit, portee, rls, roles_pg, synchro
from keryx.db import make_engine
from keryx.ids import rfc3339, utcnow
from keryx.models import AuditControle, AuditEntry, AuditPortail, Portail, SystemSetting

from .conftest import _pg_database, journal_modifiable
from .fake_syslog import RecepteurFlux
from .test_audit_export import curseur, ecrire, numeros
from .test_rls import _alembic

postgresql = pytest.mark.skipif(not os.environ.get("KERYX_TEST_PG_URL"), reason="PostgreSQL requis (KERYX_TEST_PG_URL)")

PARAMS = (("origine", "portail:ACME:1"), ("verifie", "non"))
FAUSSE = ('<110>1 2026-12-23T09:00:00.000Z console keryx - AUDIT [keryx@32473 seq="424242" actor="admin" '
          'action="client.destruction" object="DELTA" hash="' + "ab" * 32 + '"] {"details_sha256":"' + "cd" * 32 + '"}')


# ---------------------------------------------------------------------------------------------- M2
class _Reponse:
    def __init__(self, items):
        self._items = items

    def raise_for_status(self):
        pass

    def json(self):
        return {"items": self._items}


class _Http:
    def __init__(self, items):
        self.items = items

    def get(self, chemin, params=None, extensions=None):
        return _Reponse(self.items)


def _entree_scellee(cle: bytes, seq: int, prev: str, ts: str, actor="client_acme", action="auth.login_success") -> dict:
    payload = audit._payload(seq, ts, actor, action, None, None, None, {})
    sceau = hmac.new(cle, (prev + audit._canonical(payload)).encode("utf-8"), hashlib.sha256).hexdigest()
    return {"seq": seq, "ts": ts, "actor": actor, "action": action, "object_type": None, "object_id": None,
            "tenant_id": None, "details": {}, "prev_hash": prev, "hash": sceau}


class _Entree:
    """Entrée telle que la lit _ligne_syslog."""
    def __init__(self, **champs):
        self.__dict__.update(dict(seq=7, actor="client_acme", action="auth.login_failed", object_type=None,
                                  object_id=None, details={}, hash="0" * 64, verifie=False), **champs)


def _portail(app, db, world, cle: bytes | None) -> Portail:
    p = Portail(tenant_id=world["tenants"]["ACME"].id, url="https://10.30.0.11:8443",
                adresse="https://acme.portail.exemple.fr")
    db.add(p)
    db.flush()
    if cle is not None:
        p.cle_audit = app.state.box.encrypt(base64.b64encode(cle).decode(), f"portail_audit:{p.id}")
    db.commit()
    return p


def test_m2_entree_de_portail_a_date_forgee_refusee_au_rapatriement(app, db, world):
    """Le portail détient sa clé de scellement : une date qui porte des retours à la ligne est bien scellée. Elle
    est refusée quand même, et le journal de ce portail est marqué rompu."""
    cle = b"k" * 32
    p = _portail(app, db, world, cle)
    ts = "2026-12-23T09:00:00.000Z x x - - -\n" + FAUSSE + "\n<110>1 2026-12-23T09:00:01.000Z"
    n = synchro.rapatrier_audit(app.state.SessionLocal, app.state.box,
                                _Http([_entree_scellee(cle, 1, audit.GENESIS, ts)]), {}, p.id)
    db.expire_all()
    assert n == 0 and db.query(AuditPortail).count() == 0
    assert db.get(Portail, p.id).audit_rompu_seq == 1
    db.rollback()
    # Une entrée bien formée du même portail est toujours acceptée.
    bonne = _entree_scellee(cle, 1, audit.GENESIS, "2026-12-23T09:00:00.000Z")
    assert audit.verifier_sceau(cle, bonne) is True
    assert audit.verifier_sceau(cle, {**bonne, "hash": bonne["hash"].upper()}) is False


def test_m2_ligne_syslog_date_et_sceau_neutralises():
    """Dans les bornes des colonnes de PostgreSQL (32 et 64 caractères) : la date ne coupe plus la ligne, le sceau
    ne ferme plus le bloc structuré avant les paramètres « origine » et « verifie »."""
    texte, _ = audit._ligne_syslog(_Entree(ts="2026-12-23T09:00:00Z\n<110>1 x"), "console", "keryx", 2048, True, PARAMS)
    assert "\n" not in texte and texte.startswith("<110>1 - console keryx - AUDIT [keryx@32473 ")
    sceau = 'aa"] {"details_sha256":"00"} [x@1 y="'
    texte, _ = audit._ligne_syslog(_Entree(ts="2026-12-23T09:00:00.000Z", hash=sceau), "console", "keryx", 2048, True, PARAMS)
    fin = texte.index('"] ')                    # premier guillemet non échappé suivi de la fin du bloc
    bloc = texte[texte.index("[keryx@32473"):fin + 2]
    assert 'origine="portail:ACME:1"' in bloc and 'verifie="non"' in bloc
    assert '\\"\\] {' in bloc                 # guillemet et crochet du faux sceau échappés
    # Une entrée ordinaire sort à l'identique.
    texte, _ = audit._ligne_syslog(_Entree(ts="2026-12-23T09:00:00.000Z"), "console", "keryx", 2048, True, ())
    assert texte.startswith('<110>1 2026-12-23T09:00:00.000Z console keryx - AUDIT [') and 'hash="' + "0" * 64 + '"]' in texte


def test_m2_portail_sans_cle_aucune_ligne_forgee_dans_le_flux(app, db, world, settings):
    """Portail sans clé de scellement déclarée (entrées non vérifiées) : une entrée dont la date porte une ligne
    syslog est refusée au rapatriement (rupture signalée), et rien de forgé ne sort dans le flux."""
    p = _portail(app, db, world, None)
    ts = "2026-12-23T09:00:00Z\n<110>1 x"
    entree = _entree_scellee(b"x" * 32, 1, audit.GENESIS, ts)
    assert synchro.rapatrier_audit(app.state.SessionLocal, app.state.box, _Http([entree]), {}, p.id) == 0
    db.expire_all()
    assert db.get(type(p), p.id).audit_rompu_seq == 1
    with RecepteurFlux(cadrage="lf") as r:
        ex = export_audit.Exportateur(dataclasses.replace(settings, syslog_host=r.hote, syslog_port=r.port,
                                                          syslog_transport="tcp", syslog_cadrage="lf", syslog_poll_s=0),
                                      app.state.SessionLocal)
        try:
            assert ex.cycle() is True
            lignes = r.attendre(lambda x: "portail.audit_rompu" in x, delai=5)
        finally:
            ex.arreter()
    assert all(x.startswith("<110>1 ") and "AUDIT [keryx@32473 " in x for x in lignes), lignes
    assert not [x for x in lignes if 'origine="portail:ACME:1"' in x]


# ---------------------------------------------------------------------------------------------- M3
def _ecrire(SessionLocal, n, action="test.entree"):
    db = portee.session_systeme(SessionLocal, "essai")
    try:
        for i in range(n):
            audit.record(db, "analyste", action, "ticket", f"ACME-{i}", None, {"i": i})
        db.commit()
    finally:
        db.close()


def _sql(url, *instructions):
    """Écritures directes en base par ce rôle, portée système annoncée : ce qu'obtient une injection SQL ou un
    processus compromis. Aucune clé n'est utilisée. Rend le nombre de lignes touchées par instruction."""
    engine = make_engine(url)
    try:
        with engine.begin() as c:
            if engine.dialect.name == "postgresql":
                c.exec_driver_sql("SELECT set_config('keryx.portee', 'systeme', true)")
            return [c.execute(text(sql), params).rowcount for sql, params in instructions]
    finally:
        engine.dispose()


@postgresql
@pytest.mark.parametrize("instruction", [
    "DELETE FROM audit_log WHERE seq > 7",
    "UPDATE audit_log SET ts = ts WHERE seq = 1",
    "TRUNCATE audit_log",
    "UPDATE audit_portails SET actor = 'personne'",
    "TRUNCATE audit_portails",
    "ALTER TABLE audit_log DISABLE TRIGGER USER",
])
def test_m3_role_applicatif_ne_modifie_ni_ne_supprime_le_journal(app, settings, instruction):
    S = app.state.SessionLocal
    _ecrire(S, 5)
    assert controle_audit.passe(S, settings)["etat"] == controle_audit.INTEGRE      # point de contrôle à l'entrée 6
    _ecrire(S, 4)
    assert "keryx_test_app" in settings.database_url
    with pytest.raises(DBAPIError) as refus:
        _sql(settings.database_url, (instruction, {}))
    assert refus.value.orig.sqlstate == "42501", refus.value                         # droit insuffisant
    assert controle_audit.passe(S, settings)["etat"] == controle_audit.INTEGRE
    assert audit.verify_chain(portee.session_systeme(S, "essai")) == (True, None)


@postgresql
def test_m3_declencheur_refuse_aussi_le_role_proprietaire_et_se_desactive_pour_une_maintenance(app, settings):
    """Installation à un seul rôle : le propriétaire des tables n'est pas arrêté par un retrait de droits, il l'est
    par le déclencheur. Une maintenance décidée (restauration partielle) le désactive le temps d'une transaction."""
    _ecrire(app.state.SessionLocal, 3)
    proprietaire = settings.database_url_migrations
    for instruction in ("DELETE FROM audit_log WHERE seq = 3", "UPDATE audit_log SET actor = 'x' WHERE seq = 1",
                        "TRUNCATE audit_log", "UPDATE audit_portails SET actor = 'x'"):
        with pytest.raises(DBAPIError) as refus:
            _sql(proprietaire, (instruction, {}))
        assert refus.value.orig.sqlstate == "42501" and "ajout seul" in str(refus.value.orig)
    assert _sql(proprietaire, ("ALTER TABLE audit_log DISABLE TRIGGER USER", {}),
                ("DELETE FROM audit_log WHERE seq = 3", {}),
                ("ALTER TABLE audit_log ENABLE TRIGGER USER", {}))[1] == 1
    with pytest.raises(DBAPIError):
        _sql(proprietaire, ("DELETE FROM audit_log WHERE seq = 2", {}))             # déclencheur de nouveau actif


@postgresql
def test_m3_destruction_d_un_client_supprime_encore_la_copie_du_journal_de_son_portail(app, settings, db, world):
    """Seule suppression gardée au rôle applicatif : la copie du journal d'un portail, détruite avec les données du
    client en fin de prestation (PDIS IV.5.2.f)."""
    acme = world["tenants"]["ACME"]
    db.add(AuditPortail(tenant_id=acme.id, generation=1, seq=1, ts="2026-12-23T09:00:00.000Z", actor="client_acme",
                        action="auth.login_success", details={}, prev_hash=audit.GENESIS, hash="a" * 64))
    db.commit()
    assert _sql(settings.database_url, ("DELETE FROM audit_portails WHERE tenant_id = :t", {"t": acme.id})) == [1]


@postgresql
def test_m3_controle_des_roles_signale_un_droit_garde_sur_le_journal(app, settings):
    proprietaire, application = settings.database_url_migrations, settings.database_url
    assert roles_pg.etat(proprietaire, application) == []
    _sql(proprietaire, ("GRANT UPDATE, DELETE ON audit_log TO keryx_test_app", {}))
    assert roles_pg.etat(proprietaire, application) == [
        "le rôle keryx_test_app garde le droit UPDATE, DELETE sur le journal audit_log"]
    assert roles_pg.preparer(proprietaire, application)["defauts"] == []           # « keryx roles-base » les retire


@postgresql
def test_m3_migration_0045_pose_le_declencheur_du_modele(settings, app, monkeypatch):
    """Base migrée par Alembic et base créée d'après le modèle (keryx/rls.py) : même fonction, mêmes déclencheurs."""
    releve = text("SELECT c.relname, t.tgname, t.tgtype, t.tgenabled, pg_get_functiondef(t.tgfoid) FROM pg_trigger t "
                  "JOIN pg_class c ON c.oid = t.tgrelid WHERE NOT t.tgisinternal ORDER BY 1, 2")
    url, drop = _pg_database()
    try:
        _alembic(monkeypatch, url)
        migre, modele = make_engine(url), make_engine(settings.database_url_migrations)
        with migre.connect() as a, modele.connect() as b:
            assert rls.journaux_sans_declencheur(a) == [] == rls.journaux_sans_declencheur(b)
            ta, tb = a.execute(releve).all(), b.execute(releve).all()
            assert ta == tb and [x[0] for x in ta] == sorted(rls.JOURNAUX)
            a.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
            assert rls.journaux_sans_declencheur(a) == ["audit_log"]
            a.rollback()
        migre.dispose(); modele.dispose()
        _alembic(monkeypatch, url, "downgrade", "0044")
        migre = make_engine(url)
        with migre.connect() as a:
            assert a.execute(releve).all() == [] and rls.journaux_sans_declencheur(a) == sorted(rls.JOURNAUX)
            assert "seq_confirme" not in {c["name"] for c in __import__("sqlalchemy").inspect(a).get_columns("audit_export")}
        migre.dispose()
    finally:
        gc.collect()
        drop()


def test_m3_socle_ecrit_en_base_sans_entree_de_reprise_ignore(app, settings, db, caplog):
    """Qui n'a que l'écriture en base (pas la clé de scellement) modifie une entrée puis pose un « socle » dans
    system_settings, sur le dernier point de contrôle : sans entrée scellée audit.controle_reprise de ce numéro et de
    ce sceau, le socle est ignoré et la vérification complète trouve l'entrée modifiée."""
    S = app.state.SessionLocal
    _ecrire(S, 5)
    assert controle_audit.passe(S, settings)["etat"] == controle_audit.INTEGRE
    _ecrire(S, 3)
    assert controle_audit.passe(S, settings)["etat"] == controle_audit.INTEGRE
    db.rollback()
    point = db.scalars(select(AuditControle).order_by(AuditControle.seq.desc())).first()
    etat = dict(db.get(SystemSetting, controle_audit.CLE_ETAT).value)
    etat["socle"] = {"seq": point.seq, "sceau": point.sceau, "date": rfc3339(utcnow())}
    etat.pop("complete_at", None)                                   # force une vérification complète
    db.rollback()
    with journal_modifiable(settings, db) as j:
        j.get(AuditEntry, 2).actor = "personne"
    assert _sql(settings.database_url, ("UPDATE system_settings SET value = :v WHERE key = :k",
                                        {"v": json.dumps(etat), "k": controle_audit.CLE_ETAT})) == [1]
    with caplog.at_level("ERROR", logger="keryx.audit"):
        r = controle_audit.passe(S, settings)
    assert (r["etat"], r["seq_defaut"], r["portee"]) == (controle_audit.ROMPU, 2, "complète")
    assert "ne correspond à aucune entrée scellée audit.controle_reprise" in caplog.text
    db.rollback()
    assert audit.verify_chain(db) == (False, 2)


def test_m3_date_de_verification_complete_a_venir_ignoree(app, settings, db):
    """Une date de dernière vérification complète placée dans l'avenir ne reporte pas la vérification complète."""
    S = app.state.SessionLocal
    _ecrire(S, 5)
    assert controle_audit.passe(S, settings)["portee"] == "complète"
    _ecrire(S, 1)
    assert controle_audit.passe(S, settings)["portee"] == "incrémentale"
    db.rollback()
    etat = dict(db.get(SystemSetting, controle_audit.CLE_ETAT).value)
    etat["complete_at"] = "2099-01-01T00:00:00.000Z"
    db.rollback()
    _sql(settings.database_url, ("UPDATE system_settings SET value = :v WHERE key = :k",
                                 {"v": json.dumps(etat), "k": controle_audit.CLE_ETAT}))
    with journal_modifiable(settings, db) as j:
        j.get(AuditEntry, 2).actor = "personne"
    _ecrire(S, 1)
    r = controle_audit.passe(S, settings)
    assert (r["etat"], r["seq_defaut"], r["portee"]) == (controle_audit.ROMPU, 2, "complète")


def test_m3_reprise_legitime_toujours_suivie(app, settings, db):
    """Le socle posé par « keryx controle-journal --reprendre » désigne une entrée scellée : il est suivi."""
    S = app.state.SessionLocal
    _ecrire(S, 5)
    assert controle_audit.passe(S, settings)["etat"] == controle_audit.INTEGRE
    _ecrire(S, 1)
    with journal_modifiable(settings, db) as j:
        j.get(AuditEntry, 7).actor = "personne"
    assert controle_audit.passe(S, settings)["etat"] == controle_audit.ROMPU
    d = portee.session_systeme(S, "keryx controle-journal --reprendre")
    try:
        socle = controle_audit.reprendre(d, "exploitant")["socle"]
        d.commit()
    finally:
        d.close()
    _ecrire(S, 2)
    r = controle_audit.passe(S, settings)
    assert r["etat"] == controle_audit.INTEGRE and r["verifie_jusqua"] > socle["seq"]
    # … y compris par une vérification complète, qui part du socle et non de l'entrée modifiée avant lui.
    r = controle_audit.passe(S, settings, maintenant=utcnow() + __import__("datetime").timedelta(days=8))
    assert (r["etat"], r["portee"]) == (controle_audit.INTEGRE, "complète")


# ---------------------------------------------------------------------------------------------- F9
def test_f9_reprise_pendant_un_passage_du_controle_non_annulee(app, settings, db, monkeypatch):
    S = app.state.SessionLocal
    _ecrire(S, 5)
    assert controle_audit.passe(S, settings)["etat"] == controle_audit.INTEGRE
    _ecrire(S, 1)
    with journal_modifiable(settings, db) as j:
        j.get(AuditEntry, 7).actor = "personne"
    assert controle_audit.passe(S, settings)["etat"] == controle_audit.ROMPU
    vrai, fait = audit.verifier, []

    def verifier(dbv, **k):
        if not fait:                       # pendant la vérification du passage : l'exploitant lance --reprendre
            fait.append(1)
            d2 = portee.session_systeme(S, "keryx controle-journal --reprendre")
            try:
                fait.append(controle_audit.reprendre(d2, "exploitant")["etat"])
                d2.commit()
            finally:
                d2.close()
        return vrai(dbv, **k)
    monkeypatch.setattr(audit, "verifier", verifier)
    rendu = controle_audit.passe(S, settings)
    monkeypatch.setattr(audit, "verifier", vrai)
    db.rollback()
    etat = dict(db.get(SystemSetting, controle_audit.CLE_ETAT).value)
    db.rollback()
    assert fait[1] == controle_audit.INTEGRE
    assert etat["etat"] == controle_audit.INTEGRE and etat["socle"]["seq"] == 9 and rendu == etat
    # Le passage suivant part du nouveau socle et ne retrouve pas l'ancienne rupture.
    _ecrire(S, 1)
    assert controle_audit.passe(S, settings)["etat"] == controle_audit.INTEGRE


# ---------------------------------------------------------------------------------------------- M4
def _exportateur(settings, app, port, **reglages):
    return export_audit.Exportateur(dataclasses.replace(
        settings, syslog_poll_s=0, syslog_host="127.0.0.1", syslog_port=port, syslog_transport="tcp", **reglages),
        app.state.SessionLocal)


def _jusqua(ex, db, seq, delai=20):
    fin = time.monotonic() + delai
    while time.monotonic() < fin:
        if ex.cycle() and curseur(db).seq_exporte >= seq:
            return
        time.sleep(0.1)
    raise AssertionError(f"curseur {curseur(db).seq_exporte}, attendu {seq}")


def test_m4_recepteur_fige_puis_relance_aucune_entree_perdue(settings, app, db):
    """Le récepteur accepte la connexion mais ne lit plus (processus figé), puis il est tué et relancé : les 450
    entrées restées dans les tampons sont perdues pour lui. Elles n'étaient pas confirmées : elles repartent toutes,
    et non plus seulement les 200 dernières."""
    ecoute = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ecoute.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ecoute.bind(("127.0.0.1", 0))
    ecoute.listen(8)
    port = ecoute.getsockname()[1]
    ex = _exportateur(settings, app, port)
    try:
        ecrire(db, 450)
        acceptees = []
        threading.Thread(target=lambda: acceptees.append(ecoute.accept()[0]), daemon=True).start()
        assert ex.cycle() is True
        c = curseur(db)
        assert c.seq_exporte == 450 and c.seq_confirme == 0          # remis au réseau, pas tenu pour reçu
        time.sleep(0.3)
        acceptees[0].setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        acceptees[0].close()
        ecoute.close()
        with RecepteurFlux(port=port) as r:
            ecrire(db, 1)
            _jusqua(ex, db, 451)
            recus = numeros(r.attendre(lambda ligne: 'seq="451"' in ligne))
            assert sorted(set(recus)) == list(range(1, 452))
            assert recus == sorted(recus)                             # dans l'ordre
    finally:
        ex.arreter()


def test_m4_curseur_confirme_avance_avec_le_delai_et_garde_son_retard(settings, app, db):
    """Une entrée est confirmée quand elle a été remise depuis plus de KERYX_SYSLOG_REJEU_S sans coupure et que plus
    de KERYX_SYSLOG_REJEU entrées la suivent. Après une coupure, seul ce qui n'est pas confirmé repart."""
    with RecepteurFlux() as r:
        ex = _exportateur(settings, app, r.port, syslog_rejeu=2, syslog_rejeu_s=1)
        try:
            ecrire(db, 10)
            assert ex.cycle() is True
            r.attendre(lambda ligne: 'seq="10"' in ligne)
            assert ex.cycle() is True and curseur(db).seq_confirme == 0       # délai pas encore écoulé
            time.sleep(1.2)
            assert ex.cycle() is True and curseur(db).seq_confirme == 8       # 10 remises, les 2 dernières gardées
            r.couper()
            ecrire(db, 1)
            _jusqua(ex, db, 11)
            recus = numeros(r.attendre(lambda ligne: 'seq="11"' in ligne))
            assert recus == [*range(1, 11), 9, 10, 11]
            assert curseur(db).seq_confirme == 8                              # la coupure a remis le délai à zéro
        finally:
            ex.arreter()


def test_m4_un_autre_processus_repart_du_curseur_confirme(settings, app, db):
    """Le curseur confirmé est en base : le processus qui reprend l'export (bail repris, redémarrage) renvoie ce que
    le précédent n'avait pas confirmé, puis seulement la suite."""
    with RecepteurFlux() as r:
        a = _exportateur(settings, app, r.port, syslog_rejeu=0, syslog_rejeu_s=1)
        try:
            ecrire(db, 4)
            assert a.cycle() is True
            r.attendre(lambda ligne: 'seq="4"' in ligne)
            time.sleep(1.2)
            assert a.cycle() is True and curseur(db).seq_confirme == 4
            ecrire(db, 3)
            assert a.cycle() is True and curseur(db).seq_exporte == 7
            r.attendre(lambda ligne: 'seq="7"' in ligne)
        finally:
            a.arreter()
        b = _exportateur(settings, app, r.port, syslog_rejeu=0, syslog_rejeu_s=1)
        try:
            assert b.cycle() is True
            fin = time.monotonic() + 5
            while len(r.messages) < 10 and time.monotonic() < fin:
                time.sleep(0.05)
            recus = numeros(m.decode() for m in list(r.messages))
            assert sorted(recus) == [1, 2, 3, 4, 5, 5, 6, 6, 7, 7] and recus[-3:] == [5, 6, 7]
            assert b.cycle() is True and len(r.messages) == 10                 # rien n'est renvoyé deux fois
        finally:
            b.arreter()


def test_m4_migration_tient_les_curseurs_existants_pour_confirmes(tmp_path, monkeypatch):
    import sqlalchemy as sa
    url = f"sqlite:///{tmp_path}/m.db"
    _alembic(monkeypatch, url, cible="0044")
    engine = make_engine(url)
    with engine.begin() as c:
        c.execute(sa.text("INSERT INTO audit_export (cible, seq_exporte, echecs) VALUES ('console', 1234, 0)"))
    engine.dispose()
    _alembic(monkeypatch, url)
    engine = make_engine(url)
    with engine.connect() as c:
        assert c.execute(sa.text("SELECT seq_exporte, seq_confirme FROM audit_export")).all() == [(1234, 1234)]
    engine.dispose()
