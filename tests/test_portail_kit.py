"""Kit des portails séparés (ADR-0027 étape 9, ADR-0037) : commandes d'exploitation et fichiers du kit Docker.
[PDIS IV.3.13.b, c ; IV.3.8.c, d ; ANSSI-PA-022 R56]"""
import base64
import os
import pathlib
import stat

import pytest
from sqlalchemy import select

from keryx import audit, pki, projection
from keryx.cli import main as cli_main
from keryx.models import Portail, User

from .conftest import SECRET_KEY

RACINE = pathlib.Path(__file__).resolve().parents[1]


def test_pki_cree_l_autorite_et_les_certificats_sans_rien_ecraser(tmp_path, capsys):
    d = str(tmp_path / "pki")
    assert cli_main(["pki", "init", d]) == 0
    assert cli_main(["pki", "console", d]) == 0
    assert cli_main(["pki", "portail", d, "acme"]) == 0
    assert "acme.portail.keryx" in capsys.readouterr().out
    for f in ("autorite.pem", "autorite.key", "console.pem", "console.key", "portail-acme.pem", "portail-acme.key"):
        mode = stat.S_IMODE(os.stat(os.path.join(d, f)).st_mode)
        assert mode == 0o600, (f, oct(mode))          # lisibles par leur seul propriétaire, certificats compris
    assert cli_main(["pki", "init", d]) == 2           # jamais d'écrasement
    assert cli_main(["pki", "portail", d]) == 2        # clé du client manquante
    assert cli_main(["pki", "portail", d, "ac me"]) == 2


def test_usages_etendus_des_certificats(tmp_path):
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    d = str(tmp_path / "pki")
    pki.creer_autorite(d)
    console, _ = pki.emettre_console(d)
    portail, _ = pki.emettre_portail(d, "DELTA")
    eku = lambda p: list(x509.load_pem_x509_certificate(open(p, "rb").read()).extensions.get_extension_for_class(
        x509.ExtendedKeyUsage).value)
    assert eku(console) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert eku(portail) == [ExtendedKeyUsageOID.SERVER_AUTH]
    san = x509.load_pem_x509_certificate(open(portail, "rb").read()).extensions.get_extension_for_class(
        x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert san == ["delta.portail.keryx"]


@pytest.fixture
def env_console(settings, monkeypatch, db, world):
    monkeypatch.setenv("KERYX_DATABASE_URL", settings.database_url)
    monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("KERYX_MODE", "console")
    monkeypatch.delenv("KERYX_PORTAIL_CLIENT", raising=False)


def test_compte_client_cree_en_console_sans_secret(env_console, db, capsys):
    assert cli_main(["add-user", "rssi", "RSSI Acme", "client", "--clients", "ACME"]) == 0
    code = capsys.readouterr().out.strip().splitlines()[-1].strip()
    db.rollback()
    u = db.scalars(select(User).where(User.username == "rssi")).one()
    assert u.password_hash == projection.INUTILISABLE and u.totp_secret == "" and not u.enrolled
    assert u.activation_gen == 1 and len(code) >= 12


def test_declarer_un_portail_en_ligne_de_commande(env_console, db, capsys):
    cle = base64.b64encode(audit.cle_scellement(SECRET_KEY)).decode()
    assert cli_main(["declarer-portail", "ACME", "https://10.30.0.11:8443", "https://acme.portail.exemple.fr",
                     "--cle-audit", cle]) == 0
    assert "journal vérifié" in capsys.readouterr().out
    db.rollback()
    p = db.scalars(select(Portail)).one()
    assert p.url == "https://10.30.0.11:8443" and p.cle_audit
    assert cli_main(["declarer-portail", "ACME", "https://10.30.0.11:8443", "https://x.fr"]) == 2       # déjà déclaré
    assert cli_main(["declarer-portail", "DELTA", "http://10.30.0.12:8443", "https://y.fr"]) == 2       # HTTP refusé
    assert cli_main(["declarer-portail", "DELTA", "https://10.30.0.12:8443", "https://y.fr", "--cle-audit", "abc"]) == 2


def test_cle_d_audit_affichee_sur_un_portail_seulement(monkeypatch, capsys):
    monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("KERYX_MODE", "console")
    assert cli_main(["portail", "cle-audit"]) == 2
    monkeypatch.setenv("KERYX_MODE", "portail")
    monkeypatch.setenv("KERYX_PORTAIL_CLIENT", "ACME")
    assert cli_main(["portail", "cle-audit"]) == 0
    assert base64.b64decode(capsys.readouterr().out.strip()) == audit.cle_scellement(SECRET_KEY)


def test_le_kit_du_portail_sur_postgresql_et_la_console_seule_a_sortir(tmp_path):
    """Contrôle des fichiers du kit : un portail démarre en mode portail sur la base PostgreSQL du kit, comme la
    console (ADR-0038), et publie l'interface de synchronisation ; la console ouvre la seule sortie vers les portails."""
    portail = (RACINE / "deploy" / "docker" / "docker-compose.portail.yml").read_text()
    console = (RACINE / "deploy" / "docker" / "docker-compose.console.yml").read_text()
    assert "KERYX_MODE: portail" in portail and ":8443" in portail
    assert "sqlite" not in portail.lower() and "KERYX_DATABASE_URL" not in portail      # base du kit : PostgreSQL
    assert "profiles:" not in portail and "depends_on" not in portail                  # postgres et sauvegarde inchangés
    assert "KERYX_MODE: console" in console and "synchro-sortie" in console
    install = (RACINE / "deploy" / "docker" / "install.sh").read_text()
    assert "KERYX_DEPLOIEMENT" in install and "docker-compose.%s.yml" in install
    assert "dc up -d $BASE keryx caddy" in install and "BASE=postgres\n" in install and "for p in sso objets; do" in install
    assert "deploy/docker/synchro/" in (RACINE / ".gitignore").read_text()      # clés jamais versionnées
    assert 'KERYX_MODE\\" = portail' in (RACINE / "Dockerfile").read_text()
