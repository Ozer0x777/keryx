"""Points de contrôle et vérification automatiques du journal d'audit (keryx/controle_audit.py).

ADR-0007, complément du 23/12/2026 sur les points de contrôle automatiques ; constats C9, C10 et C12 du rapport sur
le journal : la tâche vérifie la chaîne depuis le dernier point vérifié, signale une rupture avec le numéro de la
première entrée en défaut, puis pose un point de contrôle conservé en base, exporté en syslog et, en option, écrit
dans un fichier d'un répertoire monté et horodaté (RFC 3161).
[PDIS IV.3.9.c ; RFC 3161 ; OWASP ASVS 5.0 16.3.4]
"""
import dataclasses
import json
import logging
import threading
from datetime import timedelta

import pytest
from sqlalchemy import delete, func, select

from keryx import audit, cli, controle_audit, taches
from keryx.config import sans_taches_de_fond
from keryx.api import create_app
from keryx.ids import rfc3339, utcnow
from keryx.models import AuditControle, AuditEntry, Portail, SystemSetting, Tenant, Timestamp

from . import tsa
from .conftest import SECRET_KEY, journal_modifiable
from .fake_syslog import RecepteurUdp
from .test_audit_export import BLOC, _admin, ecrire


@pytest.fixture
def actif(settings):
    """Réglages avec la tâche active (24 h). Les tests appellent les passages eux-mêmes."""
    return dataclasses.replace(settings, audit_controle_s=86400)


@pytest.fixture
def fabrique(app):
    return app.state.SessionLocal


def points(db):
    db.rollback()
    return db.scalars(select(AuditControle).order_by(AuditControle.seq)).all()


def actions(db, action):
    db.rollback()
    return db.scalars(select(AuditEntry).where(AuditEntry.action == action).order_by(AuditEntry.seq)).all()


# ---------------------------------------------------------------- point de contrôle
def test_point_de_controle_produit_et_conserve(db, fabrique, actif):
    ecrire(db, 5)
    etat = controle_audit.passe(fabrique, actif)
    assert etat["etat"] == "intègre" and etat["portee"] == "complète" and etat["verifie_jusqua"] == 6
    (p,) = points(db)
    e = db.get(AuditEntry, 6)
    # Le point est l'entrée dédiée : dernier numéro, sceau, sceau de tête (entrée précédente), date UTC.
    assert e.action == "audit.point_controle" and e.actor == "keryx" and e.object_id == db.get(AuditEntry, 5).hash
    assert (p.seq, p.sceau, p.tete) == (6, e.hash, db.get(AuditEntry, 5).hash)
    assert p.origine == "auto" and p.verifie_at is not None and p.created_at is not None
    assert e.details["tete_seq"] == 5 and e.details["precedent"] is None
    # La valeur conservée est celle qu'accepte la vérification manuelle (keryx verify-audit --checkpoint).
    assert audit.verify_chain(db, (p.seq, p.sceau)) == (True, None)

    # Le journal n'a pas avancé : pas de second point.
    assert controle_audit.passe(fabrique, actif)["etat"] == "intègre"
    assert len(points(db)) == 1 and audit.head(db)[0] == 6

    ecrire(db, 3)
    etat = controle_audit.passe(fabrique, actif)
    assert etat["portee"] == "incrémentale" and etat["verifie_jusqua"] == 10
    assert [x.seq for x in points(db)] == [6, 10]
    assert db.get(AuditEntry, 10).details["precedent"] == 6


def test_journal_vide_accepte(db, fabrique, actif):
    etat = controle_audit.passe(fabrique, actif)
    assert etat["etat"] == "intègre" and etat["verifie_jusqua"] == 0
    assert points(db) == [] and audit.head(db) == (0, audit.GENESIS)
    # Le point de contrôle d'un journal vide (0 et sceau d'origine) est cohérent avec un journal vide ou non.
    assert audit.verify_chain(db, (0, audit.GENESIS)) == (True, None)
    ecrire(db, 1)
    assert audit.verify_chain(db, (0, audit.GENESIS)) == (True, None)
    assert audit.verify_chain(db, (3, "0" * 64)) == (False, 3)


def test_entree_syslog_emise(db, settings):
    """Le point part par l'exportateur à curseur, comme toute entrée : la ligne porte le numéro, le sceau et le
    sceau de tête même quand les détails sont masqués."""
    with RecepteurUdp() as recepteur:
        reglages = dataclasses.replace(settings, syslog_host="127.0.0.1", syslog_port=recepteur.port, syslog_poll_s=0,
                                       audit_controle_s=86400)
        app = create_app(reglages)
        try:
            ecrire(db, 2)
            controle_audit.passe(app.state.SessionLocal, reglages)
            (p,) = points(db)
            assert app.state.export_audit.cycle() is True
            lignes = recepteur.attendre(lambda ligne: 'action="audit.point_controle"' in ligne)
            m = BLOC.search(next(ligne for ligne in lignes if 'action="audit.point_controle"' in ligne))
            assert (int(m.group(1)), m.group(2), m.group(4), m.group(5)) == (p.seq, "keryx", p.tete, p.sceau)
            assert len(lignes) == 3
        finally:
            app.state.export_audit.arreter()


# ---------------------------------------------------------------- vérification
def test_verification_incrementale(db, fabrique, actif, monkeypatch):
    ecrire(db, 50)
    controle_audit.passe(fabrique, actif)
    ecrire(db, 4)
    departs = []
    lots = audit._lots

    def espion(session, apres, relacher):
        departs.append(apres)
        return lots(session, apres, relacher)

    monkeypatch.setattr(audit, "_lots", espion)
    etat = controle_audit.passe(fabrique, actif)
    # La relecture repart de l'entrée du dernier point vérifié (51), pas de la première entrée.
    assert departs[0] == 50 and min(departs) == 50
    assert etat["portee"] == "incrémentale" and etat["entrees"] == 5 and etat["verifie_jusqua"] == 56     # le point et les 4 suivantes

    # Une entrée antérieure au dernier point vérifié n'est pas relue par la vérification incrémentale…
    with journal_modifiable(actif, db) as j:
        j.get(AuditEntry, 10).actor = "quelqu'un d'autre"
    ecrire(db, 1)
    assert controle_audit.passe(fabrique, actif)["etat"] == "intègre"
    # … mais la vérification complète, à son échéance (sept jours par défaut), la trouve.
    departs.clear()
    etat = controle_audit.passe(fabrique, actif, maintenant=utcnow() + timedelta(days=8))
    assert departs[0] == 0
    assert (etat["etat"], etat["seq_defaut"], etat["motif"], etat["portee"]) == ("rompu", 10, "sceau faux", "complète")
    # Tant que la rupture est là, les passages restent complets : l'état ne redevient pas « intègre » tout seul.
    assert controle_audit.passe(fabrique, actif)["etat"] == "rompu"


def test_verification_par_lots(db, fabrique, actif, monkeypatch):
    monkeypatch.setattr(audit, "LOT_VERIFICATION", 7)
    ecrire(db, 30)
    assert audit.verifier(db).entrees == 30 and audit.verify_chain(db) == (True, None)
    etat = controle_audit.passe(fabrique, actif)
    assert etat["etat"] == "intègre" and etat["entrees"] == 30


def _modifier(db):
    e = db.get(AuditEntry, 9)
    e.details = {"i": 999}
    return 9, "sceau faux"


def _supprimer(db):
    db.delete(db.get(AuditEntry, 9))
    return 9, "entrée manquante"


def _sceau_faux(db):
    db.get(AuditEntry, 9).hash = "f" * 64
    return 9, "sceau faux"


def _tronquer(db):
    """Suppression des dernières entrées, point de contrôle compris : seule la comparaison au point conservé la voit."""
    db.execute(delete(AuditEntry).where(AuditEntry.seq >= 5))
    return 6, "point de contrôle absent ou différent"


@pytest.mark.parametrize("alteration", [_modifier, _supprimer, _sceau_faux, _tronquer])
def test_rupture_detectee(app, db, fabrique, actif, alteration, caplog):
    ecrire(db, 5)
    controle_audit.passe(fabrique, actif)           # point de contrôle : entrée 6
    ecrire(db, 5)                                   # entrées 7 à 11
    with journal_modifiable(actif, db) as j:
        seq, motif = alteration(j)
    with caplog.at_level(logging.ERROR, logger="keryx.audit"):
        etat = controle_audit.passe(fabrique, actif)
    assert (etat["etat"], etat["seq_defaut"], etat["motif"]) == ("rompu", seq, motif)
    assert etat["rompu_depuis"] and "JOURNAL D'AUDIT ROMPU" in caplog.text
    # Entrée d'audit dédiée, avec le numéro en objet (lisible dans l'export même quand les détails sont masqués).
    (rompu,) = actions(db, "audit.controle_rompu")
    assert rompu.object_id == str(seq) and rompu.details == {"seq": seq, "motif": motif, "portee": "incrémentale"}
    # Aucun point n'est posé sur une chaîne rompue, et le passage suivant ne répète pas l'entrée.
    assert [p.seq for p in points(db)] == [6]
    depuis = etat["rompu_depuis"]
    etat = controle_audit.passe(fabrique, actif)
    assert etat["etat"] == "rompu" and etat["rompu_depuis"] == depuis
    assert len(actions(db, "audit.controle_rompu")) == 1 and [p.seq for p in points(db)] == [6]
    # État du système : « rompu », avec le numéro de la première entrée en défaut.
    vu = _admin(app, db).get("/api/v1/admin/system").json()["audit_controle"]
    assert (vu["etat"], vu["seq_defaut"], vu["motif"]) == ("rompu", seq, motif)


def test_point_conserve_en_base_compare_au_journal(db, fabrique, actif):
    """Le sceau d'une entrée de point de contrôle est remplacé dans le journal, et la chaîne recalculée derrière ne
    peut pas l'être sans la clé : la comparaison au point conservé le dit même si la relecture s'arrêtait avant."""
    ecrire(db, 3)
    controle_audit.passe(fabrique, actif)
    db.get(AuditControle, 4).sceau = "a" * 64
    db.commit()
    etat = controle_audit.passe(fabrique, actif)
    assert (etat["etat"], etat["seq_defaut"]) == ("rompu", 4)


# ---------------------------------------------------------------- sorties hors de la base
def test_fichier_externe(db, fabrique, actif, tmp_path):
    dossier = tmp_path / "points"
    reglages = dataclasses.replace(actif, audit_controle_dir=str(dossier))
    ecrire(db, 3)
    # Répertoire absent (volume non monté) : il n'est pas créé, l'erreur est notée, le point reste conservé en base.
    etat = controle_audit.passe(fabrique, reglages)
    assert etat["etat"] == "intègre" and "répertoire introuvable" in etat["erreur_fichier"]
    assert not dossier.exists() and points(db)[0].fichier_at is None
    # Volume revenu : rattrapage du point en attente, puis ajout des suivants.
    dossier.mkdir()
    ecrire(db, 2)
    etat = controle_audit.passe(fabrique, reglages)
    assert etat["erreur_fichier"] is None
    lignes = [json.loads(x) for x in (dossier / controle_audit.FICHIER).read_text(encoding="utf-8").splitlines()]
    assert [x["seq"] for x in lignes] == [4, 7] == [p.seq for p in points(db)]
    p = points(db)[-1]
    assert lignes[-1] == {"seq": 7, "sceau": p.sceau, "valeur": f"7:{p.sceau}", "tete_seq": 6, "tete": p.tete,
                          "date": rfc3339(p.created_at), "origine": "auto", "hote": "keryx", "horodatage": None}
    assert all(x.fichier_at is not None for x in points(db))

    # Qui a la base supprime la fin du journal ET les points conservés en base : le fichier, hors de la base, le dit.
    with journal_modifiable(reglages, db) as j:
        j.execute(delete(AuditEntry).where(AuditEntry.seq >= 6))
        j.execute(delete(AuditControle).where(AuditControle.seq >= 6))
    etat = controle_audit.passe(fabrique, reglages)
    assert (etat["etat"], etat["seq_defaut"]) == ("rompu", 7)
    assert etat["motif"] == "point de contrôle du fichier externe absent du journal ou différent"


def test_fichier_illisible_note_sans_rupture(db, fabrique, actif, tmp_path):
    reglages = dataclasses.replace(actif, audit_controle_dir=str(tmp_path))
    (tmp_path / controle_audit.FICHIER).write_text("pas du JSON\n", encoding="utf-8")
    ecrire(db, 1)
    etat = controle_audit.passe(fabrique, reglages)
    assert etat["etat"] == "intègre" and etat["erreur_fichier"].startswith("lecture")


@pytest.mark.skipif(not tsa.have_openssl(), reason="openssl requis pour l'autorité d'horodatage de test")
def test_horodatage_rfc3161_si_l_autorite_est_reglee(db, fabrique, actif, tmp_path):
    d = tmp_path / "tsa"
    d.mkdir()
    ca = tsa.make_pki(d)
    srv = tsa.Tsa(d)
    sortie = tmp_path / "points"
    sortie.mkdir()
    reglages = dataclasses.replace(actif, tsa_url=srv.url, tsa_ca_file=ca, tsa_allow_http=True,
                                   audit_controle_dir=str(sortie))
    try:
        ecrire(db, 2)
        etat = controle_audit.passe(fabrique, reglages)
        assert etat["erreur_horodatage"] is None and srv.calls == 1
        (p,) = points(db)
        jeton = db.get(Timestamp, p.timestamp_id)
        assert (jeton.object_type, jeton.object_id, jeton.created_by) == ("audit", "3", "keryx")
        assert jeton.message == f"keryx-v1:audit:3:{p.sceau}"       # seule l'empreinte de ce message est sortie
        from keryx import timestamping
        assert timestamping.verify(jeton.token, jeton.message.encode(), ca) == jeton.gen_time.replace(tzinfo=jeton.gen_time.tzinfo or timestamping.dt.UTC)
        # Le jeton est déposé à côté du fichier des points, qui le cite.
        assert (sortie / "keryx-point-de-controle-3.tsr").read_bytes() == jeton.token
        ligne = json.loads((sortie / controle_audit.FICHIER).read_text(encoding="utf-8").splitlines()[-1])
        assert ligne["horodatage"]["serie"] == jeton.serial and ligne["horodatage"]["fichier"] == "keryx-point-de-controle-3.tsr"
        # Un jeton par 24 h au plus, même si les passages sont plus fréquents.
        ecrire(db, 1)
        controle_audit.passe(fabrique, reglages)
        assert srv.calls == 1 and points(db)[-1].timestamp_id is None
        # Autorité en panne : le point est posé quand même, l'erreur est notée.
        srv.mode = "500"
        ecrire(db, 1)
        etat = controle_audit.passe(fabrique, reglages, maintenant=utcnow() + timedelta(days=2))
        assert etat["etat"] == "intègre" and etat["erreur_horodatage"] and len(points(db)) == 3
    finally:
        srv.stop()


# ---------------------------------------------------------------- état du système
def test_etat_du_systeme(app, db, fabrique, actif, settings):
    adm = _admin(app, db)
    vu = adm.get("/api/v1/admin/system").json()["audit_controle"]
    assert vu["etat"] == "coupé" and vu["tache"] is False and vu["point"] is None and vu["portails_rompus"] == []
    assert controle_audit.etat(db, actif)["etat"] == "en attente"       # tâche active, aucun passage encore
    db.rollback()
    controle_audit.passe(fabrique, actif)
    vu = adm.get("/api/v1/admin/system").json()["audit_controle"]
    p = points(db)[-1]
    assert vu["etat"] == "intègre" and vu["verifie_at"] and vu["portee"] == "complète" and vu["points"] == 1
    assert vu["point"] == {"seq": p.seq, "sceau": p.sceau, "valeur": f"{p.seq}:{p.sceau}", "date": rfc3339(p.created_at),
                           "origine": "auto", "fichier": False, "horodatage": None}
    # Passage trop ancien pour l'intervalle réglé : la tâche est peut-être arrêtée.
    ligne = db.get(SystemSetting, controle_audit.CLE_ETAT)
    ligne.value = {**ligne.value, "passe_at": rfc3339(utcnow() - timedelta(days=3))}
    db.commit()
    assert controle_audit.etat(db, actif)["etat"] == "en retard"
    # Journal d'un portail : la rupture constatée à l'arrivée par la synchronisation est reprise dans le même état.
    t = Tenant(key="ACME", name="ACME Industrie")
    db.add(t); db.flush()
    db.add(Portail(tenant_id=t.id, url="https://portail.acme.example:8443", adresse="https://portail.acme.example",
                   audit_rompu_seq=42))
    db.commit()
    vu = adm.get("/api/v1/admin/system").json()["audit_controle"]
    assert vu["portails_rompus"] == [{"client": "ACME", "seq": 42}]


# ---------------------------------------------------------------- tâche
def test_tache_coupee_a_zero(db, fabrique, settings):
    assert settings.audit_controle_s == 0
    ecrire(db, 2)
    assert controle_audit.tache_controle_journal(fabrique, settings) is None
    assert points(db) == [] and audit.head(db)[0] == 2 and db.get(SystemSetting, controle_audit.CLE_ETAT) is None
    avant = set(threading.enumerate())
    create_app(settings)
    assert "controle-journal" not in {t.name for t in threading.enumerate() if t not in avant}
    # Un portail ne fait pas de passage automatique : son journal est vérifié à l'arrivée dans la console.
    portail = dataclasses.replace(settings, audit_controle_s=86400, mode="portail", portail_client="ACME")
    assert controle_audit.tache_controle_journal(fabrique, portail) is None and points(db) == []


def test_tache_declaree_au_registre(settings):
    """Déclarée au registre des tâches (ADR-0043), réveillée toutes les cinq minutes au plus ; coupée à 0, sur un
    portail et pour une commande en ligne."""
    reg = {t.nom: t for t in taches.registre(dataclasses.replace(settings, audit_controle_s=86400))}
    assert reg["controle-journal"].active and reg["controle-journal"].intervalle_s == 300
    assert not {t.nom: t for t in taches.registre(settings)}["controle-journal"].active
    portail = dataclasses.replace(settings, audit_controle_s=86400, mode="portail", portail_client="ACME")
    assert not {t.nom: t for t in taches.registre(portail)}["controle-journal"].active
    assert not {t.nom: t for t in taches.registre(sans_taches_de_fond(
        dataclasses.replace(settings, audit_controle_s=86400)))}["controle-journal"].active


def test_tache_ne_passe_qu_a_l_echeance(db, fabrique, actif):
    ecrire(db, 2)
    assert controle_audit.tache_controle_journal(fabrique, actif)["etat"] == "intègre"
    ecrire(db, 2)
    assert controle_audit.tache_controle_journal(fabrique, actif) is None       # passage récent : rien à faire
    assert len(points(db)) == 1
    # L'échéance est lue dans la base : elle vaut après un redémarrage et pour un autre processus.
    ligne = db.get(SystemSetting, controle_audit.CLE_ETAT)
    ligne.value = {**ligne.value, "passe_at": rfc3339(utcnow() - timedelta(hours=23, minutes=59, seconds=30))}
    db.commit()
    assert controle_audit.tache_controle_journal(fabrique, actif)["portee"] == "incrémentale"
    assert len(points(db)) == 2


# ---------------------------------------------------------------- reprise après examen d'une rupture
def test_reprise_par_la_ligne_de_commande(db, fabrique, actif, settings, monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("KERYX_DATABASE_URL", settings.database_url)
    monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("KERYX_AUDIT_CONTROLE_DIR", str(tmp_path))
    reglages = dataclasses.replace(actif, audit_controle_dir=str(tmp_path))
    ecrire(db, 5)
    assert cli.main(["controle-journal"]) == 0                  # un passage à la demande : point à l'entrée 6
    assert "intègre" in capsys.readouterr().out and [p.seq for p in points(db)] == [6]
    ecrire(db, 3)
    controle_audit.passe(fabrique, reglages)                    # point à l'entrée 10
    with journal_modifiable(reglages, db) as j:
        j.execute(delete(AuditEntry).where(AuditEntry.seq >= 8))   # fin du journal supprimée
    assert cli.main(["controle-journal"]) == 1
    assert "ROMPUE à l'entrée 10" in capsys.readouterr().out
    # Sans rupture à l'entrée citée : rien n'est changé.
    assert cli.main(["controle-journal", "--reprendre", "3"]) == 2
    capsys.readouterr()
    assert controle_audit.etat(db, reglages)["etat"] == "rompu"
    db.rollback()
    assert cli.main(["controle-journal", "--reprendre", "10"]) == 0
    capsys.readouterr()
    (reprise,) = actions(db, "audit.controle_reprise")
    assert reprise.actor.startswith("cli:") and reprise.details["seq"] == 10
    # Le socle est l'entrée de reprise ; les points qui désignaient des entrées disparues sont retirés de la table.
    assert [(p.seq, p.origine) for p in points(db)] == [(6, "auto"), (reprise.seq, "reprise")]
    vu = controle_audit.etat(db, reglages)
    assert vu["etat"] == "intègre" and vu["reprise"]["seq"] == 10
    db.rollback()
    # Les passages suivants repartent du socle : ni l'ancienne rupture ni l'ancien point du fichier ne reviennent.
    ecrire(db, 2)
    etat = controle_audit.passe(fabrique, reglages, maintenant=utcnow() + timedelta(days=8))
    assert etat["etat"] == "intègre" and etat["portee"] == "complète"
    assert len(actions(db, "audit.controle_rompu")) == 1 and db.scalar(select(func.count()).select_from(AuditControle)) == 3
    # Une reprise sans rupture est refusée.
    with pytest.raises(controle_audit.RepriseRefusee):
        controle_audit.reprendre(db, "cli:test")
    db.rollback()
