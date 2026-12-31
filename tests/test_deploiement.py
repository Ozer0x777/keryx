"""Fichier de déploiement (ADR-0048, section 7, lot 6) : contrôles, rendu, commande. [PDIS IV.3.8.f, IV.5.1.e]"""
import dataclasses
import os
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

from keryx import deploiement
from keryx.api import create_app
from keryx.cli import main as cli_main
from keryx.config import Settings

KIT = Path(__file__).resolve().parents[1] / "deploy" / "docker"
EXEMPLE = (KIT / "deploiement.exemple.toml").read_text(encoding="utf-8")
UNE_MACHINE = """
version = 1
niveau = 1
[machines.keryx]
adresse = "10.0.0.5"
zone = "analyse"
hote = "pve-a"
roles = ["proxy", "api", "postgres", "sauvegarde"]
"""


def _refus(texte: str) -> str:
    with pytest.raises(deploiement.DeploiementInvalide) as exc:
        deploiement.lire(texte)
    return str(exc.value)


def test_exemple_et_machine_unique_acceptes():
    d = deploiement.lire(EXEMPLE)
    assert d.niveau == 2 and d.avertissements == []
    d = deploiement.lire(UNE_MACHINE)
    assert len(d.avertissements) == 2 and "KERYX_BACKUP_COPIE" in d.avertissements[0] and "fils" in d.avertissements[1]


@pytest.mark.parametrize("avant, apres, attendu", [
    ("version = 1", "version = 2", "version"),
    ("niveau = 2 ", "niveau = 4 ", "1, 2 ou 3"),
    ("niveau = 2 ", "niveau = 3 ", "le rôle api sur deux machines"),
    ("fils = 20", "fil = 20", "services.api.fil : clé inconnue"),
    ("fils = 20", 'fils = "20"', "nombre entier"),
    ("fils = 20", "fils = true", "nombre entier"),
    ("fils = 20", "fils = 2000", "de 4 à 200"),
    ("[taches]", "[tache]", "tache : clé inconnue"),
    ('hote = "pve-b"', 'hote = "pve-a"', "deux hôtes différents"),
    ('replication = "synchrone" ', 'replication = "aucune" ', "synchrone ou asynchrone"),
    ('hote = "srv-sauvegarde"', 'hote = "pve-b"', "Aucune sauvegarde hors"),
    ('hotes = ["bd-1", "bd-2"]', 'hotes = ["bd-1"]', "toutes et elles seules"),
    ('hotes = ["bd-1", "bd-2"]\n', "", "remplir base.hotes"),
    ("connexions_max = 200", "connexions_max = 60", "Connexions à la base : 65"),
    ('memoire = "16g"', 'memoire = "6g"', "an-1 : 6912 Mio"),
    ('memoire = "16g"', 'memoire = "16 Go"', "512m ou 2g"),
    ("arret_s = 25", "arret_s = 60", "arret_s"),
    ("bail_s = 120", "bail_s = 5", "bail_s"),
    ("ingestion_par_minute = 3000", "ingestion_par_minute = 500", "pas sous la valeur par défaut"),
    ('zone = "administration"', 'zone = "interne"', "zone"),
    ('roles = ["sauvegarde"]', 'roles = ["sauvegarde", "api"]', "sur plusieurs machines"),
    ('roles = ["sauvegarde"]', 'roles = ["sauvegarde", "portail"]', "un portail est seul"),
    ('type = "disque"', 'type = "bande"', "disque ou objet"),
    ('adresse = "10.10.20.11"', 'adresse = "10.10.20.11\\nx: y"', "adresse IP ou nom DNS"),
    ("[machines.an-1]", '[machines."an 1"]', "minuscules"),
    ('adresse = "10.10.20.11"', 'adresse = "fe80::1%x\\nvolumes: {}"', "adresse IP ou nom DNS"),
    ("processeurs = 4.0", "processeurs = nan", "nombre positif"),
    ("processeurs = 4.0", "processeurs = inf", "nombre positif"),
    ("fils = 20", "fils = 120", "processus_max : 288 au moins"),
])
def test_controles(avant, apres, attendu):
    assert avant in EXEMPLE
    assert attendu in _refus(EXEMPLE.replace(avant, apres, 1))


def test_aucun_secret():
    assert "aucun secret" in _refus(EXEMPLE + '\n[services.antivirus]\nmot_cle = "x"\n')
    assert "ressemble à un secret" in _refus(EXEMPLE.replace('"10.10.20.11"', '"postgresql://keryx:motdepasse@bd-1/keryx"'))
    assert "ressemble à un secret" in _refus(EXEMPLE.replace('"pve-b"', f'"{"a" * 43}"'))
    assert "inconnue" in _refus(EXEMPLE.replace("bail_s", "cycle_s"))          # « cycle » n'est pas « cle »


def test_un_service_oublie_n_est_pas_coupe():
    """Sans le rôle, COMPOSE_PROFILES décide comme avant : l'antivirus d'une installation existante continue."""
    r = deploiement.rendre(deploiement.lire(EXEMPLE.replace('"antivirus", ', "", 1)), "an-1")
    assert "clamav" not in r and "garage" not in r


def test_worker_a_part():
    a_part = EXEMPLE.replace('"worker", ', "", 1) + """
[machines.wk-1]
adresse = "10.10.20.12"
zone = "analyse"
hote = "pve-b"
roles = ["worker"]
"""
    assert "stockage objet" in _refus(a_part)
    d = deploiement.lire(a_part.replace('type = "disque"', 'type = "objet"'))
    api, worker = deploiement.rendre(d, "an-1"), deploiement.rendre(d, "wk-1")
    assert "  worker:\n    profiles: !override [autre-machine]\n" in api
    assert "  keryx:\n    profiles: !override [autre-machine]\n" in worker
    assert "migrations:" in worker and 'KERYX_TACHES: "worker"' in worker and 'KERYX_TACHES: "worker"' in api
    assert "WEB_CONCURRENCY" not in worker


def test_niveau_3():
    trois = EXEMPLE.replace("niveau = 2 ", "niveau = 3 ").replace('type = "disque"', 'type = "objet"') + """
[machines.an-2]
adresse = "10.10.20.12"
zone = "analyse"
hote = "pve-b"
memoire = "16g"
roles = ["proxy", "api", "worker", "antivirus"]
"""
    d = deploiement.lire(trois)
    un, deux = deploiement.rendre(d, "an-1"), deploiement.rendre(d, "an-2")
    assert 'KERYX_MACHINE: "an-1"' in un and 'KERYX_MACHINE: "an-2"' in deux
    ligne = f'KERYX_DEPLOIEMENT_EMPREINTE: "{d.empreinte}"'
    assert ligne in un and ligne in deux and d.empreinte != deploiement.lire(EXEMPLE).empreinte
    assert "stockage objet" in _refus(trois.replace('type = "objet"', 'type = "disque"'))
    assert "deux hôtes" in _refus(trois.replace('hote = "pve-b"\nmemoire = "16g"', 'hote = "pve-a"\nmemoire = "16g"'))
    assert "Connexions à la base : 115" in _refus(trois.replace("connexions_max = 200", "connexions_max = 110"))
    assert "vont ensemble" in _refus(trois.replace('["proxy", "api", "worker", "antivirus"]', '["api", "worker"]')
                                     .replace('roles = ["sauvegarde"]', 'roles = ["sauvegarde", "proxy"]'))
    assert "niveau 3 seulement" in _refus(trois.replace("niveau = 3 ", "niveau = 2 "))


def test_rendu():
    d = deploiement.lire(EXEMPLE)
    r = deploiement.rendre(d, "an-1")
    assert "COMPOSE_FILE : docker-compose.base-externe.yml:docker-compose.deploiement.yml" in r
    assert "KERYX_BASE_HOTES=10.10.20.21,10.10.20.22:5432" in r and "postgres:" not in r.split("services:")[1]
    for ligne in ('WEB_CONCURRENCY: "2"', 'KERYX_API_FILS: "20"', 'KERYX_INGEST_INSTANCE_LIMIT: "6000"', "mem_limit: 2048m",
                  'KERYX_INGEST_CLIENT_LIMIT_MAX: "3000"', 'KERYX_DB_POOL_SIZE: "5"', 'KERYX_RATE_LIMIT_BACKEND: "db"'):
        assert ligne in r, ligne
    with pytest.raises(deploiement.DeploiementInvalide, match="ne reçoit pas ce kit"):
        deploiement.rendre(d, "bd-1")
    with pytest.raises(deploiement.DeploiementInvalide, match="inconnue"):
        deploiement.rendre(d, "zz")
    une = deploiement.rendre(deploiement.lire(UNE_MACHINE), "keryx")
    assert "base-externe" not in une and "  postgres:\n    mem_limit: 1024m" in une and 'KERYX_TACHES: "api"' in une


def test_les_variables_rendues_sont_lues_par_keryx(monkeypatch):
    """Une variable mal nommée serait sans effet, sans aucune erreur."""
    config = (KIT.parents[1] / "keryx" / "config.py").read_text(encoding="utf-8")
    d = deploiement.lire(EXEMPLE)
    for role in ("api", "worker"):
        for nom in deploiement.variables(d, role):
            assert f'"{nom}"' in config, nom
    limites = tomllib.loads(EXEMPLE)["limites"]
    assert {t: set(v) for t, v in limites.items()} == {t: set(v) for t, v in deploiement.LIMITES.items()}
    for nom, valeur in deploiement.variables(d, "api").items():
        monkeypatch.setenv(nom, valeur)
    s = Settings(secret_key="x")
    assert (s.api_processus, s.api_fils, s.db_pool_size, s.pieces_client_max_mo) == (2, 20, 10, 20480)


def test_commande(tmp_path, capsys):
    fichier = tmp_path / "deploiement.toml"
    fichier.write_text(EXEMPLE, encoding="utf-8")
    assert cli_main(["deploiement", "verifier", str(fichier)]) == 0 and "niveau 2, 4 machine(s)" in capsys.readouterr().out
    assert cli_main(["deploiement", "rendre", str(fichier)]) == 2
    capsys.readouterr()
    assert cli_main(["deploiement", "rendre", str(fichier), "--machine", "an-1"]) == 0
    assert capsys.readouterr().out == deploiement.rendre(deploiement.lire(EXEMPLE), "an-1")
    noms = tmp_path / "noms"
    noms.write_text("KERYX_DOMAIN\nKERYX_TACHES_BAIL_S\n", encoding="utf-8")
    assert cli_main(["deploiement", "verifier", str(fichier), "--noms-env", str(noms)]) == 1
    assert "KERYX_TACHES_BAIL_S : réglé aussi dans .env" in capsys.readouterr().err
    noms.write_text("KERYX_SECRET_KEY=valeur-privee\n", encoding="utf-8")
    assert cli_main(["deploiement", "verifier", str(fichier), "--noms-env", str(noms)]) == 2
    assert "valeur-privee" not in capsys.readouterr().err
    assert cli_main(["deploiement", "verifier", str(tmp_path / "absent")]) == 2


def test_plusieurs_processus_refusent_les_limites_en_memoire(settings):
    with pytest.raises(RuntimeError, match="WEB_CONCURRENCY"):
        create_app(dataclasses.replace(settings, api_processus=2, rate_limit_backend="memory"))
    create_app(dataclasses.replace(settings, api_processus=2, rate_limit_backend="db"))


@pytest.mark.skipif(not shutil.which("docker"), reason="docker requis")
@pytest.mark.parametrize("texte, machine, externe", [(EXEMPLE, "an-1", True), (UNE_MACHINE, "keryx", False)])
def test_docker_compose_accepte_le_rendu(tmp_path, texte, machine, externe):
    rendu = tmp_path / "docker-compose.deploiement.yml"
    rendu.write_text(deploiement.rendre(deploiement.lire(texte), machine), encoding="utf-8")
    fichiers = [KIT / "docker-compose.yml", *([KIT / "docker-compose.base-externe.yml"] if externe else []), rendu]
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "KERYX_SECRET_KEY": "x", "POSTGRES_PASSWORD": "x",
           "POSTGRES_APP_PASSWORD": "x", "KERYX_BASE_HOTES": "bd-1,bd-2:5432"}
    r = subprocess.run(["docker", "compose", "--project-directory", str(tmp_path), *(x for f in fichiers for x in ("-f", str(f))),
                        "config", "--services"], capture_output=True, text=True, env=env, timeout=60)
    if "is not a docker command" in r.stderr or "unknown" in r.stderr[:60]:
        pytest.skip("docker compose absent")
    assert r.returncode == 0, r.stderr
    services = set(r.stdout.split())
    attendus = {"caddy", "keryx", "migrations", "sauvegarde"} | ({"worker", "clamav"} if externe else {"postgres"})
    assert services == attendus
