"""Plusieurs instances de Keryx (ADR-0048, lot 9, section 27) : registre, clé maîtresse, et un vrai essai avec deux API et
deux workers dont un de chaque est tué pendant une charge. [PDIS IV.3.9, IV.5.1.e ; RFC 6587]"""
import copy
import dataclasses
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.exc import OperationalError

from keryx import audit, backup, instances
from keryx.api import create_app
from keryx.cli import main as cli_main
from keryx.db import make_engine, make_session_factory
from keryx.ids import utcnow
from keryx.models import ApiKey, AuditEntry, InstanceKeryx, SystemSetting, TacheFond, Tenant, Ticket
from keryx.security import new_api_key, new_secret_key

from .conftest import ALERT_SSH_BRUTEFORCE, SECRET_KEY, _outils_serveur, login, session_de_test

DEPOT = Path(__file__).resolve().parents[1]


def _presence(app, settings, role, machine) -> instances.Presence:
    p = instances.Presence(app.state.SessionLocal, settings, role)
    p.machine = machine
    p.signe()
    return p


# ------------------------------------------------------------------------------------------------ registre
def test_registre_et_ecarts(app, db, world, settings, tmp_path):
    a = _presence(app, settings, "api", "an-1")
    _presence(app, settings, "worker", "an-1")
    db.rollback()
    e = instances.etat(db)
    assert [(i["machine"], i["role"], i["en_marche"]) for i in e["liste"]] == [("an-1", "api", True), ("an-1", "worker", True)]
    assert e["ecarts"] == []                                           # même répertoire de pièces, vu par deux processus
    # Une seconde machine avec son propre disque, et des fichiers locaux différents pour l'API seulement.
    ca = tmp_path / "ca.pem"
    ca.write_text("autorité", encoding="utf-8")
    ailleurs = dataclasses.replace(settings, attachments_dir=str(tmp_path / "an-2"), syslog_ca=str(ca))
    b = _presence(app, ailleurs, "api", "an-2")
    db.rollback()
    e = instances.etat(db)
    assert [(x["quoi"], x["role"]) for x in e["ecarts"]] == [("depot", None), ("fichiers", "api")]
    assert e["ecarts"][0]["machines"] == ["an-1", "an-2"]
    vu = login(app, db, "admin").get("/api/v1/admin/system").json()["instances"]
    assert vu["ecarts"] == e["ecarts"] and len(vu["liste"]) == 3
    assert SECRET_KEY not in json.dumps(vu) and instances.empreinte_cle(SECRET_KEY) not in json.dumps(vu)
    # Une instance muette n'est plus comparée, puis disparaît.
    db.execute(update(InstanceKeryx).where(InstanceKeryx.id == b.id).values(vue_at=utcnow() - timedelta(minutes=5)))
    db.commit()
    e = instances.etat(db)
    assert e["ecarts"] == [] and [i["en_marche"] for i in e["liste"]] == [True, True, False]
    db.execute(update(InstanceKeryx).where(InstanceKeryx.id == b.id).values(vue_at=utcnow() - timedelta(days=2)))
    db.commit()
    a.signe()
    a.arreter()
    db.rollback()
    assert [i["role"] for i in instances.etat(db)["liste"]] == ["worker"]


def test_stockage_objet_compare_par_bucket(settings):
    un = dataclasses.replace(settings, storage_backend="s3", s3_bucket="pieces", s3_endpoint="https://a")
    assert instances.empreintes(un)["depot"] == instances.empreintes(dataclasses.replace(un, s3_endpoint="https://b"))["depot"]
    assert instances.empreintes(un)["depot"] != instances.empreintes(dataclasses.replace(un, s3_bucket="autre"))["depot"]


def test_le_temoin_n_est_pas_sauvegarde(settings, tmp_path):
    assert instances.empreintes(settings)["depot"]
    assert (Path(settings.attachments_dir) / instances.TEMOIN).is_file()
    source = Path(backup.__file__).read_text(encoding="utf-8")
    assert f'"{instances.TEMOIN}"' in source


def test_temoin_pose_par_plusieurs_processus_a_la_fois(tmp_path):
    for essai in range(50):
        dossier = str(tmp_path / str(essai))
        with ThreadPoolExecutor(8) as fils:
            lus = set(fils.map(instances._temoin, [dossier] * 8))
        assert len(lus) == 1 and None not in lus
        assert os.listdir(dossier) == [instances.TEMOIN]
    (tmp_path / "0" / instances.TEMOIN).write_text("", encoding="ascii")
    assert instances._temoin(str(tmp_path / "0"))                       # écriture interrompue : refait
    assert instances._temoin(str(tmp_path / "absent"), creer=False) is None
    assert not (tmp_path / "absent").exists()                          # partage non monté : jamais créé


def test_cle_controlee_plus_tard_si_la_base_manquait_au_demarrage(app, db, world, settings, monkeypatch):
    _presence(app, settings, "api", "an-1")
    p = instances.Presence(app.state.SessionLocal, dataclasses.replace(settings, secret_key=new_secret_key()), "api")
    reelle, recus = p._session, []

    def absente():
        raise OperationalError("SELECT 1", {}, Exception("base arrêtée"))
    monkeypatch.setattr(p, "_session", absente)
    monkeypatch.setattr(instances, "INTERVALLE_S", 0.05)
    monkeypatch.setattr(instances.os, "kill", lambda pid, sig: recus.append((pid, sig)))
    p.demarrer()                                                       # la base ne répond pas : démarre quand même
    time.sleep(0.2)
    assert recus == [] and p._fil.is_alive()
    monkeypatch.setattr(p, "_session", reelle)
    p._fil.join(10)
    assert recus == [(os.getpid(), signal.SIGTERM)]
    db.rollback()
    assert len(db.scalars(select(InstanceKeryx)).all()) == 1


# ------------------------------------------------------------------------------------------------ clé maîtresse
def test_une_autre_cle_ne_demarre_pas(app, db, world, settings, monkeypatch, capsys):
    with TestClient(app) as c:
        assert c.get("/healthz").status_code == 200
        db.rollback()
        assert len(db.scalars(select(InstanceKeryx)).all()) == 1
    db.rollback()
    assert db.scalars(select(InstanceKeryx)).all() == []               # arrêt propre : elle quitte le registre
    autre = new_secret_key()
    try:
        with pytest.raises(instances.CleDifferente):
            with TestClient(create_app(dataclasses.replace(settings, secret_key=autre))):
                pass
        db.rollback()
        assert db.scalars(select(InstanceKeryx)).all() == []
        # Changement voulu : déclaré par une commande, inscrit au journal.
        monkeypatch.setenv("KERYX_DATABASE_URL", settings.database_url)
        monkeypatch.setenv("KERYX_SECRET_KEY", autre)
        assert cli_main(["cle-acceptee"]) == 0 and cli_main(["cle-acceptee"]) == 0
        assert "déjà" in capsys.readouterr().out
        db.rollback()
        assert db.get(SystemSetting, instances.CLE_MAITRESSE).value == {"empreinte": instances.empreinte_cle(autre)}
        assert len(db.scalars(select(AuditEntry).where(AuditEntry.action == "base.cle_acceptee")).all()) == 1
    finally:
        audit.configure(settings.secret_key)


# ------------------------------------------------------------------------------------------------ essai réel
class Recepteur(threading.Thread):
    """Récepteur syslog TCP (RFC 6587, cadrage par octets) : garde les numéros des entrées reçues."""

    def __init__(self):
        super().__init__(daemon=True)
        self.prise = socket.create_server(("127.0.0.1", 0))
        self.port, self.recus = self.prise.getsockname()[1], []

    def run(self):
        while True:
            try:
                c, _ = self.prise.accept()
            except OSError:
                return
            threading.Thread(target=self._lire, args=(c,), daemon=True).start()

    def _lire(self, c):
        tampon = b""
        with c:
            while True:
                try:
                    recu = c.recv(65536)
                except OSError:
                    return
                if not recu:
                    return
                tampon += recu
                while (m := re.match(rb"(\d+) ", tampon)) and len(tampon) >= m.end() + int(m[1]):
                    message, tampon = tampon[m.end():m.end() + int(m[1])], tampon[m.end() + int(m[1]):]
                    if s := re.search(rb'seq["=: ]+"?(\d+)', message):
                        self.recus.append(int(s[1]))


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _attendre(condition, delai_s: float, quoi: str):
    fin = time.monotonic() + delai_s
    while time.monotonic() < fin:
        if condition():
            return
        time.sleep(0.2)
    raise AssertionError(quoi)


def _appel(port: int, chemin: str, corps: bytes | None = None, cle: str | None = None) -> int:
    r = urllib.request.Request(f"http://127.0.0.1:{port}{chemin}", data=corps, headers={
        "Content-Type": "application/json", **({"Authorization": f"Bearer {cle}"} if cle else {})})
    try:
        with urllib.request.urlopen(r, timeout=20) as reponse:
            return reponse.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except OSError:
        return 0


def test_deux_api_deux_workers_un_de_chaque_tue_pendant_la_charge(tmp_path):
    outils = _outils_serveur()
    if not outils:
        pytest.skip("initdb et pg_ctl requis (PATH ou KERYX_PG_BIN)")
    audit.configure(SECRET_KEY)
    racine, port_pg = tempfile.mkdtemp(prefix="kx-"), _port()
    subprocess.run([outils[0], "-D", f"{racine}/d", "-U", "keryx", "--auth=trust", "-E", "UTF8"], check=True, capture_output=True)
    subprocess.run([outils[1], "-D", f"{racine}/d", "-w", "-l", f"{racine}/journal", "-o",
                    f"-p {port_pg} -k {racine} -c listen_addresses=127.0.0.1 -c fsync=off", "start"], check=True, capture_output=True)
    url = f"postgresql+psycopg://keryx@127.0.0.1:{port_pg}/postgres"
    recepteur = Recepteur()
    recepteur.start()
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("KERYX_")}, "KERYX_DATABASE_URL": url,
           "KERYX_SECRET_KEY": SECRET_KEY, "KERYX_ATTACHMENTS_DIR": str(tmp_path / "pieces"), "KERYX_COOKIE_SECURE": "false",
           "KERYX_TACHES": "worker", "KERYX_TACHES_BAIL_S": "15", "KERYX_SYSLOG_HOST": "127.0.0.1",
           "KERYX_SYSLOG_PORT": str(recepteur.port), "KERYX_SYSLOG_TRANSPORT": "tcp", "KERYX_SYSLOG_POLL_S": "1"}
    processus: dict[str, subprocess.Popen] = {}
    moteur = make_engine(url)
    try:
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=DEPOT, env=env, check=True, capture_output=True)
        db = session_de_test(make_session_factory(moteur))
        cle, prefixe, empreinte = new_api_key()
        t = Tenant(key="ACME", name="ACME", contact_emails=[])
        db.add(t)
        db.flush()
        db.add(ApiKey(tenant_id=t.id, name="wazuh", key_hash=empreinte, prefix=prefixe))
        db.commit()

        def lancer(nom, *commande):
            with open(tmp_path / f"{nom}.log", "wb") as sortie:
                processus[nom] = subprocess.Popen([sys.executable, "-m", *commande], cwd=DEPOT, stdout=sortie, stderr=sortie,
                                                  env={**env, "KERYX_MACHINE": nom[-1]})

        ports = {"api-a": _port(), "api-b": _port()}
        for nom, port in ports.items():
            lancer(nom, "uvicorn", "keryx.api:create_app", "--factory", "--host", "127.0.0.1", "--port", str(port))
        for nom in ("worker-a", "worker-b"):
            lancer(nom, "keryx.cli", "worker")
        for port in ports.values():
            _attendre(lambda port=port: _appel(port, "/readyz") == 200, 40, "API non prête")

        def instances_en_marche():
            db.rollback()
            e = instances.etat(db)
            assert e["ecarts"] == []
            return len([i for i in e["liste"] if i["en_marche"]])
        _attendre(lambda: instances_en_marche() == 4, 40, "quatre instances attendues")

        def envoyer(n: int) -> bool:
            """Comme un répartiteur : l'autre instance si la première ne répond pas."""
            a = copy.deepcopy(ALERT_SSH_BRUTEFORCE)
            corps = json.dumps(dict(a, id=f"instances.{n}", rule=dict(a["rule"], id=str(103000 + n % 20)))).encode()
            noms = ["api-a", "api-b"] if n % 2 else ["api-b", "api-a"]
            return any(_appel(ports[noms[i % 2]], "/api/v1/ingest/wazuh", corps, cle) in (200, 201) for i in range(4))

        def tenue_par() -> str:
            db.rollback()
            return db.scalar(select(TacheFond.dernier_detenteur).where(TacheFond.nom == "export-audit")) or ""
        _attendre(lambda: tenue_par() != "", 30, "export du journal non commencé")
        with ThreadPoolExecutor(8) as envois:
            futurs = [envois.submit(envoyer, n) for n in range(300)]
            while sum(f.done() for f in futurs) < 80:
                time.sleep(0.02)
            pid = tenue_par().split(":")[1]
            tue = next(n for n in ("worker-a", "worker-b") if str(processus[n].pid) == pid)
            for nom in ("api-a", tue):                                 # arrêt brutal, en plein travail
                processus[nom].send_signal(signal.SIGKILL)
            assert all(f.result() for f in futurs)                     # aucune alerte refusée ni perdue

        db.rollback()
        assert db.scalar(select(func.count()).select_from(Ticket)) == 20
        assert db.scalar(select(func.sum(Ticket.occurrences))) == 300  # aucune en double
        assert audit.verify_chain(db)[0]
        # Le worker restant reprend l'export à l'échéance du bail : aucun trou dans ce que le récepteur a reçu.
        tete = db.scalar(select(func.max(AuditEntry.seq)))
        _attendre(lambda: set(range(1, tete + 1)) <= set(recepteur.recus), 60, "trou dans l'export du journal")
        survivant = "worker-b" if tue == "worker-a" else "worker-a"
        assert tenue_par().split(":")[1] == str(processus[survivant].pid)
        # Arrêt propre des deux autres : elles quittent le registre, les deux tuées y restent.
        for nom in ("api-b", survivant):
            processus[nom].send_signal(signal.SIGTERM)
            assert processus[nom].wait(40) in (0, -signal.SIGTERM)
        db.rollback()
        assert db.scalar(select(func.count()).select_from(InstanceKeryx)) == 2
        db.close()
    finally:
        for p in processus.values():
            if p.poll() is None:
                p.kill()
            p.wait(10)
        recepteur.prise.close()
        moteur.dispose()
        subprocess.run([outils[1], "-D", f"{racine}/d", "-w", "-m", "immediate", "stop"], capture_output=True)
        shutil.rmtree(racine, ignore_errors=True)
