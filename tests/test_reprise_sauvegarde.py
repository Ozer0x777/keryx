"""Sauvegarde horaire, copie hors machine et numérotation après restauration. [PDIS IV.3.6 ; ADR-0048, section 16.2]"""
import os
import subprocess
import time
from pathlib import Path

import pytest
from sqlalchemy import select

from keryx import audit, backup, reglages, reprise
from keryx.cli import main as cli_main
from keryx.db import make_engine, make_session_factory
from keryx.models import AuditEntry, Tenant

from .conftest import ALERT_SSH_BRUTEFORCE, SECRET_KEY, ingest, session_de_test

KIT = Path(__file__).resolve().parent.parent / "deploy" / "docker"


def _env(settings, monkeypatch):
    if not settings.database_url.startswith("sqlite"):
        pytest.skip("test propre à SQLite")
    monkeypatch.setenv("KERYX_DATABASE_URL", settings.database_url)
    monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("KERYX_ATTACHMENTS_DIR", settings.attachments_dir)


def _restauree(dest):
    audit.configure(SECRET_KEY)
    return session_de_test(make_session_factory(make_engine(f"sqlite:///{dest}/keryx.db")))


def test_restauration_ne_redonne_pas_un_numero_deja_notifie(app, db, world, alert, settings, tmp_path, monkeypatch, capsys):
    _env(settings, monkeypatch)
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    out = str(tmp_path / "s.kxb")
    assert cli_main(["backup", out]) == 0
    db.expire_all()
    avant = {t.key: t.next_seq for t in db.scalars(select(Tenant)).all()}
    db.rollback()
    assert cli_main(["restore", out, "--to", str(tmp_path / "r")]) == 0
    assert "ACME : prochain ticket ACME-1002" in capsys.readouterr().out
    rdb = _restauree(tmp_path / "r")
    assert {t.key: t.next_seq for t in rdb.scalars(select(Tenant)).all()} == {k: v + 1000 for k, v in avant.items()}
    assert audit.verify_chain(rdb) == (True, None)
    actions = [a.action for a in rdb.scalars(select(AuditEntry)).all()]
    assert actions.count("base.restauration") == 1 and actions.count("client.numerotation") == len(avant)
    rdb.close()
    # L'instance d'origine n'est pas touchée.
    db.expire_all()
    assert {t.key: t.next_seq for t in db.scalars(select(Tenant)).all()} == avant


def test_marge_choisie_ou_nulle(app, db, world, alert, settings, tmp_path, monkeypatch):
    _env(settings, monkeypatch)
    out = str(tmp_path / "s.kxb")
    backup.create(settings.database_url, settings.attachments_dir, SECRET_KEY, out)
    for marge in (0, 50):
        dest = tmp_path / f"r{marge}"
        assert cli_main(["restore", out, "--to", str(dest), "--marge", str(marge)]) == 0
        rdb = _restauree(dest)
        assert {t.next_seq for t in rdb.scalars(select(Tenant)).all()} == {1 + marge}
        rdb.close()
    with pytest.raises(SystemExit):
        cli_main(["restore", out, "--to", str(tmp_path / "x"), "--marge", "-5"])


def test_apres_restauration_sur_la_base_courante(app, db, world, settings, monkeypatch):
    _env(settings, monkeypatch)
    assert cli_main(["apres-restauration", "--marge", "10"]) == 0
    db.expire_all()
    assert {t.next_seq for t in db.scalars(select(Tenant)).all()} == {11}


def test_numeros_de_reglage_et_de_regle_wazuh_jamais_redonnes_apres_une_restauration(app, db, world, settings, monkeypatch):
    """[PDIS IV.2.1.n] Le réglage ACME-R2 et la règle 110001, créés après la sauvegarde, sont perdus avec la base mais
    restent connus du client et du manager Wazuh."""
    _env(settings, monkeypatch)
    t = {x.key: x for x in db.scalars(select(Tenant)).all()}

    def ouvrir(cle):
        r = reglages.nouveau(db, t[cle], rule_id="5712", type="niveau", origine="veille", motif="essai",
                             definition={}, cree_par="essai", tickets=[])
        reglages.attribuer_numero(db, r)
        db.commit()
        return r.ref, r.numero_wazuh
    assert ouvrir("ACME") == ("ACME-R1", 110000)
    for _ in range(2):                          # deux restaurations de suite : la marge s'ajoute
        db.rollback()
        assert cli_main(["apres-restauration"]) == 0
        db.expire_all()
    assert ouvrir("ACME") == ("ACME-R202", 110201) and ouvrir("ACME") == ("ACME-R203", 110202)
    assert ouvrir("DELTA") == ("DELTA-R201", 110203)


def test_planchers_des_reglages_poses_quelle_que_soit_la_base(db, world):
    """Joué aussi sous PostgreSQL avec la Row-Level Security (les essais par la commande sont propres à SQLite)."""
    reprise.avancer_numerotation(db, "essai", 10)
    db.commit()
    t = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    r = reglages.nouveau(db, t, rule_id="5712", type="niveau", origine="veille", motif="x", definition={}, cree_par="essai", tickets=[])
    assert (r.ref, reglages.attribuer_numero(db, r)) == ("ACME-R11", 110010)


# ---------------------------------------------------------------- script du kit
def _script(tmp_path, *args, copie=None, **env):
    faux = tmp_path / "bin"
    faux.mkdir(exist_ok=True)
    (faux / "python").write_text('#!/bin/sh\nfor a in "$@"; do f=$a; done\necho archive > "$f"\n', encoding="utf-8")
    (faux / "sleep").write_text("#!/bin/sh\nkill $PPID\n", encoding="utf-8")       # un seul tour de boucle
    for f in faux.iterdir():
        f.chmod(0o755)
    for d in ("dest", "etat"):
        (tmp_path / d).mkdir(exist_ok=True)
    return subprocess.run(["sh", str(KIT / "sauvegarde.sh"), *args], capture_output=True, text=True, timeout=20, env={
        "PATH": f"{faux}:{os.environ['PATH']}", "SAUVEGARDE_DEST": str(tmp_path / "dest"), "SAUVEGARDE_ETAT": str(tmp_path / "etat"),
        "SAUVEGARDE_COPIE": str(copie or "/dev/null"), **env})


def test_copie_hors_machine_seulement_si_le_partage_est_monte(tmp_path):
    partage = tmp_path / "partage"
    partage.mkdir()
    r = _script(tmp_path, copie=partage)
    assert "partage non monté" in r.stderr and list(partage.iterdir()) == []
    assert _script(tmp_path, "--etat", copie=partage).returncode == 1          # sauvegarde faite, copie manquante
    (partage / ".keryx-copie").touch()
    _script(tmp_path, copie=partage)
    assert list((partage / "keryx").glob("*.kxb")) and not list((partage / "keryx").glob(".*.partiel"))
    assert _script(tmp_path, "--etat", copie=partage).returncode == 0
    (partage / ".keryx-copie").unlink()                                        # partage démonté : dit tout de suite
    assert _script(tmp_path, "--etat", copie=partage).returncode == 1


def test_deux_installations_sur_le_meme_partage_ne_se_purgent_pas(tmp_path):
    partage = tmp_path / "partage"
    (partage / "portail.exemple.eu").mkdir(parents=True)
    (partage / ".keryx-copie").touch()
    autre = partage / "portail.exemple.eu" / "keryx-20200101T000000Z.kxb"
    autre.touch()
    reste = partage / "console.exemple.eu" / ".keryx-20200101T000000Z.kxb.partiel"
    reste.parent.mkdir()
    reste.touch()
    _script(tmp_path, copie=partage, KERYX_BACKUP_KEEP="1", SAUVEGARDE_INSTANCE="console.exemple.eu")
    assert autre.exists() and len(list(reste.parent.glob("*.kxb"))) == 1 and not reste.exists()


def _archives(tmp_path, *noms):
    (tmp_path / "dest").mkdir(exist_ok=True)
    for n in noms:
        (tmp_path / "dest" / f"keryx-{n}.kxb").write_text("x", encoding="utf-8")


def _restantes(tmp_path):
    return sorted(p.name[6:-4] for p in (tmp_path / "dest").glob("*.kxb"))


def test_une_archive_par_jour_gardee_quatorze_jours_en_plus_des_dernieres(tmp_path):
    _archives(tmp_path, *[f"202001{j:02d}T{h:02d}0000Z" for j in range(1, 21) for h in (1, 9, 23)])
    _script(tmp_path)
    r = _restantes(tmp_path)
    # 48 plus récentes (celle du jour comprise) ; les 14 derniers jours sont tous dans ces 48.
    assert len(r) == 48
    _archives(tmp_path, *[f"202002{j:02d}T{h:02d}0000Z" for j in range(1, 29) for h in range(24)])
    _script(tmp_path)
    r = _restantes(tmp_path)
    assert len([x for x in r if x.startswith("202002") and x.endswith("T230000Z")]) >= 12 and "20200216T230000Z" in r
    assert "20200216T220000Z" not in r and "20200210T230000Z" not in r


def test_nombre_d_archives_choisi_reste_un_maximum_et_la_nouvelle_est_gardee(tmp_path):
    _archives(tmp_path, "20990101T000000Z", "20990102T000000Z", "20200101T000000Z")      # horloge corrigée en arrière
    _script(tmp_path, KERYX_BACKUP_KEEP="2")
    r = _restantes(tmp_path)
    assert len(r) == 3 and r[1:] == ["20990101T000000Z", "20990102T000000Z"] and r[0] > "2020"
    assert "20200101T000000Z" not in r


def test_disque_plein_les_plus_vieilles_archives_cedent_la_place(tmp_path):
    _archives(tmp_path, *[f"2020010{j}T000000Z" for j in range(1, 7)])
    for p in (tmp_path / "dest").glob("*.kxb"):
        p.write_bytes(b"x" * 4096)
    faux = tmp_path / "bin"
    faux.mkdir()
    (faux / "df").write_text("#!/bin/sh\nprintf 'e\\nd 1 1 1 1%% /\\n'\n", encoding="utf-8")          # 1 Kio libre
    r = _script(tmp_path)
    assert "PLACE INSUFFISANTE" in r.stderr
    assert [x for x in _restantes(tmp_path) if x < "2021"] == ["20200104T000000Z", "20200105T000000Z", "20200106T000000Z"]


def test_archive_interrompue_ne_prend_pas_son_nom_definitif(settings, tmp_path, monkeypatch):
    if not settings.database_url.startswith("sqlite"):
        pytest.skip("test propre à SQLite")

    def coupe(_source, dest, _cle):
        dest.write(b"debut")
        raise OSError("disque plein")
    monkeypatch.setattr(backup, "encrypt_stream", coupe)
    with pytest.raises(OSError):
        backup.create(settings.database_url, settings.attachments_dir, SECRET_KEY, str(tmp_path / "s.kxb"))
    assert not list(tmp_path.glob("s.kxb*"))


def test_apres_restauration_refuse_un_journal_rompu(app, db, world, settings, monkeypatch, capsys):
    _env(settings, monkeypatch)
    monkeypatch.setattr(audit, "verify_chain", lambda *a, **k: (False, 1))
    assert cli_main(["apres-restauration"]) == 1 and "NON avancée" in capsys.readouterr().err
    db.expire_all()
    assert {t.next_seq for t in db.scalars(select(Tenant)).all()} == {1}


def test_sonde_lit_l_age_de_la_derniere_sauvegarde(tmp_path):
    assert _script(tmp_path, "--etat").returncode == 1
    _script(tmp_path)
    assert _script(tmp_path, "--etat").returncode == 0
    vieux = time.time() - 2 * 3600 - 60
    os.utime(tmp_path / "etat" / "derniere-sauvegarde-reussie", (vieux, vieux))
    assert _script(tmp_path, "--etat").returncode == 1
    assert _script(tmp_path, "--etat", KERYX_BACKUP_INTERVAL_S="86400").returncode == 0


def test_kit_sauvegarde_chaque_heure_et_dit_quand_rien_ne_sort_de_la_machine():
    compose = (KIT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "KERYX_BACKUP_INTERVAL_S:-3600}" in compose and "SAUVEGARDE_INSTANCE: ${KERYX_DOMAIN" in compose
    assert "${KERYX_BACKUP_COPIE:-/dev/null}:/copie" in compose
    install = (KIT / "install.sh").read_text(encoding="utf-8")
    assert "SAUVEGARDES SUR CETTE MACHINE SEULEMENT" in install and "AUCUNE SAUVEGARDE PLANIFIÉE" in install
    assert install.count("avertir_sauvegarde") == 2          # définie, puis appelée à la fin
