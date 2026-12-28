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


def test_journal_non_archive_quand_le_partage_n_est_pas_monte():
    r = subprocess.run(["/bin/sh", str(KIT / "postgres" / "archiver-pgbackrest.sh"), "x"], capture_output=True, text=True,
                       env={"PATH": "/nonexistent"})
    assert r.returncode == 1 and "partage non monté" in r.stderr
