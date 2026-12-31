"""Base PostgreSQL avec réplica (ADR-0048, lot 8, section 24) : barrière de sortie, bascule vers le réplica promu,
numérotation après la bascule, option « base externe » du kit. Deux vrais serveurs, sur cette machine.
[PDIS IV.2.3.g, IV.2.3.j, IV.5.1.e]"""
import copy
import os
import shutil
import smtplib
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select, text

from keryx import audit, backup, barriere, notify
from keryx.api import create_app
from keryx.cli import main as cli_main
from keryx.config import Settings
from keryx.db import Base, make_engine, make_session_factory
from keryx.models import ApiKey, AuditEntry, Notification, Tenant, Ticket
from keryx.security import new_api_key

from .conftest import ALERT_SSH_BRUTEFORCE, SECRET_KEY, _outils_serveur, ingest, session_de_test

KIT = Path(__file__).resolve().parents[1] / "deploy" / "docker"


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Paire:
    """Un primaire et son réplica synchrone, réglés comme le demande docs/base-externe.md."""

    def __init__(self, racine: str, pg_ctl: str, basebackup: str):
        self.racine, self.pg_ctl, self.ports = Path(racine), pg_ctl, {"a": _port(), "b": _port()}
        self.basebackup = basebackup

    def commande(self, nom: str, *action: str, mode: str = "fast") -> None:
        subprocess.run([self.pg_ctl, "-D", str(self.racine / nom), "-w", "-t", "60", "-m", mode,
                        "-l", str(self.racine / f"journal-{nom}"), "-o", f"-p {self.ports[nom]} -k {self.racine}", *action],
                       check=True, capture_output=True)

    def creer_replica(self) -> None:
        subprocess.run([self.basebackup, "-D", str(self.racine / "b"), "-X", "stream", "-c", "fast", "-R",
                        "-d", f"host=127.0.0.1 port={self.ports['a']} user=keryx application_name=replica"],
                       check=True, capture_output=True)
        self.commande("b", "start")
        self.attendre_replica()

    def attendre_replica(self) -> None:
        e = create_engine(self.url("a"))
        try:
            for _ in range(150):
                with e.connect() as c:
                    if c.scalar(text("SELECT count(*) FROM pg_stat_replication WHERE sync_state = 'sync'")):
                        return
                time.sleep(0.1)
        finally:
            e.dispose()
        raise AssertionError("réplica non raccordé")

    def url(self, *noms: str) -> str:
        hotes = "&".join(f"host=127.0.0.1:{self.ports[n]}" for n in noms)
        return f"postgresql+psycopg://keryx@/postgres?{hotes}&target_session_attrs=read-write&connect_timeout=3"


@pytest.fixture
def paire():
    outils = _outils_serveur()
    basebackup = shutil.which("pg_basebackup", path=os.environ.get("KERYX_PG_BIN"))
    if not outils or not basebackup:
        pytest.skip("initdb, pg_ctl et pg_basebackup requis (PATH ou KERYX_PG_BIN)")
    racine = tempfile.mkdtemp(prefix="kx-")
    p = Paire(racine, outils[1], basebackup)
    subprocess.run([outils[0], "-D", f"{racine}/a", "-U", "keryx", "--auth=trust", "-E", "UTF8"], check=True, capture_output=True)
    with open(f"{racine}/a/postgresql.conf", "a", encoding="utf-8") as f:
        f.write("listen_addresses = '127.0.0.1'\nfsync = off\nsynchronous_commit = local\n"
                "synchronous_standby_names = 'replica'\n")
    p.commande("a", "start")
    try:
        yield p
    finally:
        for nom in ("a", "b"):
            subprocess.run([p.pg_ctl, "-D", f"{racine}/{nom}", "-w", "-m", "immediate", "stop"], capture_output=True)
        shutil.rmtree(racine, ignore_errors=True)


def _application(paire, tmp_path, **reglages):
    settings = Settings(database_url=paire.url("a", "b"), secret_key=SECRET_KEY, attachments_dir=str(tmp_path / "pieces"),
                        cookie_secure=False, barriere_s=1, **reglages)
    moteur = make_engine(settings.database_url)
    Base.metadata.create_all(moteur)
    moteur.dispose()
    app = create_app(settings)
    cle, prefixe, empreinte = new_api_key()
    db = session_de_test(make_session_factory(make_engine(settings.database_url, immediate=False)))
    t = Tenant(key="ACME", name="ACME Industrie", contact_emails=["soc@acme.test"])
    db.add(t)
    db.flush()
    db.add(ApiKey(tenant_id=t.id, name="wazuh", key_hash=empreinte, prefix=prefixe))
    db.commit()
    return app, db, cle


def _alerte(n: int) -> dict:
    a = copy.deepcopy(ALERT_SSH_BRUTEFORCE)
    return dict(a, id=f"bascule.{n}", rule=dict(a["rule"], id=str(102000 + n)))


def _actions(db, prefixe: str) -> list[AuditEntry]:
    db.rollback()
    return list(db.scalars(select(AuditEntry).where(AuditEntry.action.like(prefixe + "%")).order_by(AuditEntry.seq)))


# ------------------------------------------------------------------------------------------------ barrière
def test_barriere_replica_present_absent_puis_revenu(paire, tmp_path, monkeypatch):
    app, db, _ = _application(paire, tmp_path)
    paire.creer_replica()
    fabrique, s = app.state.SessionLocal, app.state.settings
    debut = time.monotonic()
    assert barriere.attendre(fabrique, s, "essai") is True and time.monotonic() - debut < 0.9
    assert _actions(db, "replication.") == []

    paire.commande("b", "stop")
    debut = time.monotonic()
    assert barriere.attendre(fabrique, s, "essai") is False
    assert 0.9 < time.monotonic() - debut < 5                          # l'attente est bornée
    debut = time.monotonic()
    assert barriere.attendre(fabrique, s, "essai") is False
    assert time.monotonic() - debut < 0.5                              # et n'est pas refaite à chaque envoi
    assert [e.details for e in _actions(db, "replication.absente")] == [{"delai_s": 1, "usage": "essai"}]
    # Aucune écriture ordinaire n'attend le réplica.
    debut = time.monotonic()
    audit.record(db, "essai", "essai.ecriture")
    db.commit()
    assert time.monotonic() - debut < 0.9

    paire.commande("b", "start")
    paire.attendre_replica()
    monkeypatch.setattr(barriere, "PAUSE_S", 0)
    barriere._etat(app.state.SessionLocal.kw["bind"]).prochain_essai = 0
    assert barriere.attendre(fabrique, s, "essai") is True
    [e] = _actions(db, "replication.retablie")
    assert e.details["envois_sans_replica"] == 2
    db.rollback()
    assert audit.verify_chain(db)[0]


def test_barriere_sans_effet_quand_elle_n_a_pas_lieu(paire, tmp_path, settings):
    app, db, _ = _application(paire, tmp_path)                         # réplica déclaré, jamais raccordé
    s = app.state.settings
    s.barriere_s = 0
    debut = time.monotonic()
    assert barriere.attendre(app.state.SessionLocal, s, "essai") is True and time.monotonic() - debut < 0.5
    sqlite = make_session_factory(make_engine(f"sqlite:///{tmp_path}/x.db"))
    s.barriere_s = 1
    assert barriere.attendre(sqlite, s, "essai") is True
    # Base injoignable : pas d'exception, l'envoi suit son chemin.
    paire.commande("a", "stop", mode="immediate")
    assert barriere.attendre(app.state.SessionLocal, s, "essai") is False


def test_barriere_plus_de_connexion_libre_les_envois_ne_font_pas_la_queue(paire, tmp_path):
    """Pool plein : un envoi attend une connexion, les autres partent après le délai, et les suivants n'attendent plus."""
    app, _, _ = _application(paire, tmp_path)
    s = app.state.settings
    petit = make_session_factory(create_engine(paire.url("a"), pool_size=1, max_overflow=0, pool_timeout=2))
    tenue = petit.kw["bind"].connect()
    durees = []

    def envoyer():
        debut = time.monotonic()
        assert barriere.attendre(petit, s, "essai") is False
        durees.append(time.monotonic() - debut)

    fils = [threading.Thread(target=envoyer) for _ in range(6)]
    for f in fils:
        f.start()
    for f in fils:
        f.join()
    assert len(durees) == 6 and max(durees) < 3.5                      # un par un, il aurait fallu 12 secondes
    debut = time.monotonic()
    assert barriere.attendre(petit, s, "essai") is False and time.monotonic() - debut < 0.5
    tenue.close()
    petit.kw["bind"].dispose()


def test_verrou_du_journal_tenu_l_inscription_est_refaite_plus_tard(paire, tmp_path):
    app, db, _ = _application(paire, tmp_path)
    audit.record(db, "essai", "essai.verrou")                          # l'appelant tient le verrou du journal
    debut = time.monotonic()
    assert barriere.attendre(app.state.SessionLocal, app.state.settings, "essai") is False
    assert time.monotonic() - debut < 8
    db.commit()
    assert _actions(db, "replication.absente") == []
    barriere._etat(app.state.SessionLocal.kw["bind"]).prochain_essai = 0
    barriere.attendre(app.state.SessionLocal, app.state.settings, "essai")
    assert len(_actions(db, "replication.absente")) == 1


def test_un_courriel_part_meme_sans_replica(paire, tmp_path, monkeypatch):
    app, db, cle = _application(paire, tmp_path, smtp_host="relais.test", smtp_from="keryx@test")
    ordre = []
    reelle = barriere._attendre_replica
    monkeypatch.setattr(barriere, "_attendre_replica", lambda *a: (ordre.append("barrière"), reelle(*a))[1])
    monkeypatch.setattr(notify, "_send", lambda *a: ordre.append("envoi"))
    monkeypatch.setattr(smtplib, "SMTP", None)
    assert ingest(app, cle, _alerte(1)).status_code == 201
    db.rollback()
    assert ordre == ["barrière", "envoi"]
    assert db.scalars(select(Notification)).one().status == "envoye"
    assert _actions(db, "replication.absente")[0].details["usage"] == "notification"


# ------------------------------------------------------------------------------------------------ bascule
def test_bascule_sous_charge_puis_numerotation(paire, tmp_path, monkeypatch, capsys):
    app, db, cle = _application(paire, tmp_path)
    paire.creer_replica()
    acquittees, erreurs, arret = [], [], threading.Event()

    def charge(depart: int) -> None:
        n = depart
        while not arret.is_set():
            n += 1
            try:
                r = ingest(app, cle, _alerte(n))
                (acquittees if r.status_code == 201 else erreurs).append(r.json().get("ticket", r.status_code))
            except Exception as exc:  # noqa: BLE001
                erreurs.append(type(exc).__name__)
            time.sleep(0.02)

    fils = [threading.Thread(target=charge, args=(k * 5000,)) for k in range(3)]
    for f in fils:
        f.start()
    time.sleep(2)
    assert barriere.attendre(app.state.SessionLocal, app.state.settings, "essai") is True
    garanties = list(acquittees)                                       # tout ce qui précède est sur le réplica
    # Le réplica refuse la commande tant qu'il n'est pas promu.
    monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("KERYX_DATABASE_URL", paire.url("b").replace("read-write", "any"))
    assert cli_main(["apres-bascule"]) == 1 and "réplica" in capsys.readouterr().err
    paire.commande("a", "stop", mode="immediate")
    paire.commande("b", "promote")
    avant = len(acquittees)
    for _ in range(200):
        if len(acquittees) > avant + 10:
            break
        time.sleep(0.1)
    arret.set()
    for f in fils:
        f.join(30)
    assert len(acquittees) > avant + 10, erreurs[-3:]                  # l'application a suivi, sans redémarrage
    db.close()
    s2 = session_de_test(make_session_factory(make_engine(paire.url("a", "b"), immediate=False)))
    refs = [r for r, in s2.execute(select(Ticket.ref))]
    assert len(refs) == len(set(refs)) and set(garanties) <= set(refs)
    assert audit.verify_chain(s2)[0]
    suivant = s2.scalar(select(Tenant.next_seq))
    s2.rollback()

    monkeypatch.setenv("KERYX_DATABASE_URL", paire.url("a", "b"))
    assert cli_main(["apres-bascule"]) == 0 and "avancée de 100" in capsys.readouterr().out
    s2.expire_all()
    assert s2.scalar(select(Tenant.next_seq)) == suivant + 100
    [e] = _actions(s2, "base.bascule")
    assert e.details == {"marge": 100, "clients": 1}
    assert _actions(s2, "client.numerotation")[0].details["motif"] == "bascule"
    assert audit.verify_chain(s2)[0]
    s2.close()
    if shutil.which("pg_dump"):                                        # la sauvegarde suit la même URL
        info = backup.create(paire.url("a", "b"), str(tmp_path / "pieces"), SECRET_KEY, str(tmp_path / "s.krx"))
        assert info and (tmp_path / "s.krx").stat().st_size > 10_000


def test_apres_bascule_sans_objet_sous_sqlite(settings, app, world, monkeypatch, capsys):
    if not settings.database_url.startswith("sqlite"):
        pytest.skip("SQLite seulement")
    monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("KERYX_DATABASE_URL", settings.database_url)
    assert cli_main(["apres-bascule"]) == 2 and "PostgreSQL" in capsys.readouterr().err


def test_apres_bascule_refait_la_transaction_annulee_par_un_interblocage(app, db, world, settings, monkeypatch, capsys):
    from sqlalchemy.exc import OperationalError

    from keryx import cli, reprise

    class Croise(Exception):
        sqlstate = "40P01"

    reel, essais = reprise.avancer_numerotation, []

    def croiser(*args):
        essais.append(1)
        if len(essais) < limite[0]:
            raise OperationalError("UPDATE tenants", {}, Croise())
        return reel(*args)

    monkeypatch.setattr(reprise, "avancer_numerotation", croiser)
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)
    avant = world["tenants"]["ACME"].next_seq
    limite = [3]
    assert cli._avancer(db, settings, "essai", None, motif="bascule") is True and len(essais) == 3
    db.expire_all()
    assert db.scalar(select(Tenant.next_seq).where(Tenant.key == "ACME")) == avant + reprise.MARGE_BASCULE
    essais.clear()
    limite = [99]
    assert cli._avancer(db, settings, "essai", None, motif="bascule") is False and len(essais) == 5
    assert "trop occupée" in capsys.readouterr().err


# ------------------------------------------------------------------------------------------------ kit
def test_installation_ne_redemarre_pas_la_base_du_kit():
    s = (KIT / "install.sh").read_text(encoding="utf-8")
    assert 'in *base-externe*) BASE=""' in s and "dc up -d postgres" not in s


def test_option_base_externe_du_kit():
    s = (KIT / "docker-compose.base-externe.yml").read_text(encoding="utf-8")
    assert "profiles: [base-du-kit]" in s and s.count("target_session_attrs=read-write") == 2
    assert s.count("sslmode=verify-full") == 2                         # chiffré et contrôlé par défaut
    # Le mot de passe du propriétaire du schéma ne va qu'au service migrations.
    assert s.count("POSTGRES_PASSWORD") == 2 and s.index("  migrations:") < s.index("POSTGRES_PASSWORD") < s.index("  keryx:")
