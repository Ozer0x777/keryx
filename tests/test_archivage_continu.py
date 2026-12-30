"""Archivage continu de la base dans le kit. [PDIS IV.3.6 ; ADR-0048, lot 3]"""
import os
import re
import subprocess
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parent.parent / "deploy" / "docker"
SCRIPTS = ["exercice-archivage.sh", "restaurer-archive.sh", "postgres/archivage.sh", "postgres/archiver-pgbackrest.sh"]


@pytest.mark.parametrize("nom", SCRIPTS)
def test_scripts_valides_et_executables(nom):
    assert subprocess.run(["sh", "-n", str(KIT / nom)], capture_output=True).returncode == 0
    assert os.access(KIT / nom, os.X_OK)


def test_option_absente_du_kit_par_defaut_et_meme_postgresql():
    base = (KIT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "pgbackrest" not in base and "KERYX_ARCHIVE" not in base
    image = re.search(r"image: (postgres:\S+)", base).group(1)
    assert f"ARG POSTGRES_IMAGE={image}\n" in (KIT / "postgres" / "Dockerfile").read_text(encoding="utf-8")


def test_depot_chiffre_et_disque_de_la_base_protege():
    conf = (KIT / "postgres" / "pgbackrest.conf").read_text(encoding="utf-8")
    assert "repo1-cipher-type=aes-256-cbc" in conf and "archive-push-queue-max=" in conf
    assert not re.search(r"^repo1-cipher-pass", conf, re.M)          # la clé vient de .env
    option = (KIT / "docker-compose.archivage.yml").read_text(encoding="utf-8")
    assert "archive_command=/usr/local/bin/archiver-pgbackrest.sh %p" in option   # pgBackRest exige son nom
    assert "network_mode: none" in option and "KERYX_ARCHIVE_CLE:?" in option


def _faux(tmp_path, nom, texte):
    d = tmp_path / "bin"
    d.mkdir(exist_ok=True)
    (d / nom).write_text("#!/bin/sh\n" + texte, encoding="utf-8")
    (d / nom).chmod(0o755)


def _lancer(tmp_path, script, *args):
    return subprocess.run(["sh", str(KIT / "postgres" / script), *args], capture_output=True, text=True, timeout=20, env={
        "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "KERYX_ARCHIVE_TROU": str(tmp_path / "trou"), "ARCHIVAGE_ETAT": str(tmp_path),
        "ARCHIVAGE_DEPOT": str(tmp_path / "depot"), "KERYX_ARCHIVE_TEMOIN": str(tmp_path / "depot" / ".keryx-depot"), "APPELS": str(tmp_path / "appels")})


def test_partage_demonte_pgbackrest_decide_quand_meme_sans_ecrire_en_local(tmp_path):
    """La limite des journaux en attente est appliquée par pgBackRest : sans l'appeler, le disque de la base se remplirait."""
    _faux(tmp_path, "pgbackrest", 'echo "$*" >> "$APPELS"; exit 103\n')
    r = _lancer(tmp_path, "archiver-pgbackrest.sh", "pg_wal/1")
    assert r.returncode == 1 and "partage non monté" in r.stderr
    assert "--repo1-path=/depot-non-monte archive-push pg_wal/1" in (tmp_path / "appels").read_text()
    _faux(tmp_path, "pgbackrest", "exit 0\n")                       # réussite sans dépôt : jamais crue
    assert _lancer(tmp_path, "archiver-pgbackrest.sh", "pg_wal/1").returncode == 1
    _faux(tmp_path, "pgbackrest", "echo \"WARN: dropped WAL file '1' because archive queue exceeded 4GB\"\n")
    assert _lancer(tmp_path, "archiver-pgbackrest.sh", "pg_wal/1").returncode == 0 and (tmp_path / "trou").exists()


def test_journaux_abandonnes_sauvegarde_immediate_et_sonde_rouge(tmp_path):
    depot = tmp_path / "depot"
    depot.mkdir()
    (depot / ".keryx-depot").touch()
    (depot / ".derniere-sauvegarde").touch()                        # sauvegarde récente : aucune ne serait due
    (tmp_path / "dernier-controle-reussi").touch()
    _faux(tmp_path, "sleep", "kill $PPID\n")
    _faux(tmp_path, "pgbackrest", 'echo "$*" >> "$APPELS"\n')
    assert _lancer(tmp_path, "archivage.sh", "--etat").returncode == 0
    _lancer(tmp_path, "archivage.sh")
    assert "backup" not in (tmp_path / "appels").read_text()
    (tmp_path / "trou").touch()
    assert _lancer(tmp_path, "archivage.sh", "--etat").returncode == 1
    _faux(tmp_path, "pgbackrest", 'case "$*" in *backup) exit 1 ;; esac\n')
    _lancer(tmp_path, "archivage.sh")                               # sauvegarde refusée : le trou reste signalé
    assert _lancer(tmp_path, "archivage.sh", "--etat").returncode == 1
    _faux(tmp_path, "pgbackrest", 'echo "$*" >> "$APPELS"\n')
    _lancer(tmp_path, "archivage.sh")
    assert "backup" in (tmp_path / "appels").read_text() and _lancer(tmp_path, "archivage.sh", "--etat").returncode == 0
    (depot / ".keryx-depot").unlink()
    assert _lancer(tmp_path, "archivage.sh", "--etat").returncode == 1
    _lancer(tmp_path, "archivage.sh")
    assert not (tmp_path / "dernier-controle-reussi").exists()


def test_journal_verifie_avant_la_numerotation_et_depot_lu_avant_l_arret():
    s = (KIT / "restaurer-archive.sh").read_text(encoding="utf-8")
    assert s.index("verify-audit") < s.index("apres-restauration") and s.index("--stanza=keryx info") < s.index("docker compose stop")
    assert "keryx.base-avant=$PROJET" in s and "keryx.base-avant=$PROJET" in (KIT / "uninstall.sh").read_text(encoding="utf-8")


def test_un_disque_local_n_est_pas_accepte_comme_partage_sans_accord(tmp_path):
    install = (KIT / "install.sh").read_text(encoding="utf-8")
    fonctions = install[install.index("demander() {"):install.index("# Un partage monté APRÈS")]
    _faux(tmp_path, "stat", 'case "$*" in "-f -c %T"*) echo "$TYPE" ;; */) echo 1 ;; *) echo 2 ;; esac\n')

    def essai(type_, accord=""):
        return subprocess.run(["sh", "-euc", 'dire() { :; }; erreur() { exit 1; }; INTERACTIF=0; D_PARTAGE="$ACCORD"\n' + fonctions + '\ncontroler_copie "$1"', "sh", str(tmp_path)],
                              env={"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "TYPE": type_, "ACCORD": accord}).returncode
    assert [essai(t) for t in ("nfs", "smb2", "btrfs", "ext2/ext3", "tmpfs")] == [0, 0, 1, 1, 1] and essai("xfs", "oui") == 0


def test_meme_image_postgresql_avec_et_sans_archivage():
    """Dependabot met à jour docker-compose.yml seulement : l'image de l'archivage doit suivre."""
    base = set(re.findall(r"image: (postgres:\S+@sha256:[0-9a-f]{64})", (KIT / "docker-compose.yml").read_text(encoding="utf-8")))
    assert len(base) == 1 and f"ARG POSTGRES_IMAGE={base.pop()}" in (KIT / "postgres" / "Dockerfile").read_text(encoding="utf-8")
