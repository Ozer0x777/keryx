"""Correctifs de la revue de la 0.19.0 : filtre de l'ORM sur les tables filles (F21), rôle PostgreSQL qui contourne
la Row-Level Security (F4), bail perdu d'une tâche de fond (F8), kit Docker (F14, F15, F17, F18).
[PDIS IV.3.8.g ; OWASP ASVS 5.0.0 8, 13, 15.4]
"""
import copy
import gc
import os
import subprocess
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import aliased

from sqlalchemy.exc import OperationalError

from keryx import cli, portee, roles_pg, taches
from keryx.api import create_app
from keryx.config import Settings
from keryx.db import make_engine
from keryx.models import Attachment, Comment, CustodyEvent, TacheFond, Ticket, TicketEvent

from .conftest import ALERT_CRITICAL, ALERT_SSH_BRUTEFORCE, SECRET_KEY, _pg_admin, _pg_creer, _pg_database

RACINE = Path(__file__).parents[1]
KIT = RACINE / "deploy" / "docker"
postgresql = pytest.mark.skipif(not os.environ.get("KERYX_TEST_PG_URL"), reason="PostgreSQL requis (KERYX_TEST_PG_URL)")


# ---------------------------------------------------------------------------------------------- F21
def _semer(app, db, world):
    c = TestClient(app)
    for cle, alerte in (("ACME", ALERT_SSH_BRUTEFORCE), ("DELTA", ALERT_CRITICAL)):
        r = c.post("/api/v1/ingest/wazuh", json=copy.deepcopy(alerte),
                   headers={"Authorization": f"Bearer {world['keys'][cle]}"})
        assert r.status_code == 201, r.text
    ids = {}
    for cle in ("ACME", "DELTA"):
        t = db.scalars(select(Ticket).where(Ticket.tenant_id == world["tenants"][cle].id)).one()
        db.add(Comment(ticket_id=t.id, author_id=world["users"][f"analyst_{cle.lower()}"].id,
                       body_html=f"<p>SECRET-{cle}</p>", visible_client=False))
        ids[cle] = t.id
    db.commit()
    return ids


def test_f21_tables_filles_bornees_par_le_filtre_de_l_orm_sans_leur_table_parente(app, db, world):
    """Requêtes de l'ORM sur une table fille seule (commentaires, événements d'un ticket), sans charger le ticket :
    elles ne rendent que les lignes dont le ticket est dans la portée, sous SQLite comme sous PostgreSQL."""
    ids = _semer(app, db, world)
    assert db.scalar(select(func.count()).select_from(TicketEvent).where(TicketEvent.ticket_id == ids["DELTA"])) > 0
    db.rollback()
    s = app.state.SessionLocal()
    try:
        portee.declarer(s, portee.portee_clients([world["tenants"]["ACME"].id]))
        assert s.scalars(select(Comment.body_html)).all() == ["<p>SECRET-ACME</p>"]
        assert [c.body_html for c in s.scalars(select(Comment))] == ["<p>SECRET-ACME</p>"]
        C2 = aliased(Comment)
        assert s.scalars(select(C2.body_html).where(C2.ticket_id == ids["DELTA"])).all() == []
        assert s.scalars(select(TicketEvent).where(TicketEvent.ticket_id == ids["DELTA"])).all() == []
        assert s.scalar(select(func.count()).select_from(TicketEvent).where(TicketEvent.ticket_id == ids["DELTA"])) == 0
        assert s.scalar(select(func.count()).select_from(TicketEvent).where(TicketEvent.ticket_id == ids["ACME"])) > 0
        assert s.scalar(select(func.count()).select_from(Comment)) == 1
        # Écritures en masse par l'ORM : bornées de la même façon.
        assert s.execute(update(Comment).where(Comment.ticket_id == ids["DELTA"]).values(body_html="x")).rowcount == 0
        assert s.execute(delete(Comment).where(Comment.ticket_id == ids["DELTA"])).rowcount == 0
        s.rollback()
        # Jointure avec la table parente : inchangée.
        assert s.scalars(select(Comment.body_html).join(Ticket, Ticket.id == Comment.ticket_id)).all() == ["<p>SECRET-ACME</p>"]
        s.rollback()
        # Table fille d'une autre table parente (chaîne de possession d'une pièce) : même règle.
        assert s.scalars(select(CustodyEvent)).all() == []
        assert s.scalar(select(func.count()).select_from(Attachment)) == 0
    finally:
        s.close()
    db.rollback()
    assert db.scalar(select(func.count()).select_from(Comment)) == 2          # rien n'a été modifié chez DELTA
    assert db.scalars(select(Comment.body_html).where(Comment.ticket_id == ids["DELTA"])).all() == ["<p>SECRET-DELTA</p>"]


def test_f21_tables_filles_sans_portee_aucune_ligne_admin_aucune_ligne_systeme_tout(app, db, world):
    ids = _semer(app, db, world)
    db.rollback()
    s = app.state.SessionLocal()
    try:
        assert s.scalars(select(Comment.body_html)).all() == []                # aucune portée annoncée
        s.rollback()
        portee.declarer(s, portee.Portee(portee.ADMIN))
        assert s.scalars(select(Comment.body_html)).all() == []                # l'Admin ne lit aucun contenu
        assert s.scalars(select(TicketEvent).where(TicketEvent.ticket_id == ids["ACME"])).all() == []
        s.rollback()
        with portee.systeme(s, "essai"):
            assert len(s.scalars(select(Comment.body_html)).all()) == 2
    finally:
        s.close()


def test_f21_limite_restante_sql_brut_sous_sqlite(app, db, world):
    """Limite connue, gardée : le SQL brut sur une table fille n'est borné que par la Row-Level Security de
    PostgreSQL. Sous SQLite, aucune barrière de la base : l'essai fixe ce comportement pour qu'il reste documenté."""
    _semer(app, db, world)
    db.rollback()
    s = app.state.SessionLocal()
    try:
        portee.declarer(s, portee.portee_clients([world["tenants"]["ACME"].id]))
        n = s.execute(text("SELECT count(*) FROM comments")).scalar()
        assert n == (1 if app.state.engine.dialect.name == "postgresql" else 2)
    finally:
        s.close()



# ---------------------------------------------------------------------------------------------- F4
@postgresql
def test_f4_role_superutilisateur_signale_au_demarrage_et_par_roles_base(tmp_path, caplog, capsys):
    """Installation à un seul rôle, superutilisateur : la Row-Level Security ne s'applique pas à lui. L'API le dit
    au démarrage (erreur au journal, sans refuser de démarrer) et « keryx roles-base --etat » rend le code 1."""
    import uuid
    admin, _ = _pg_admin()
    nom = "keryx_t_" + uuid.uuid4().hex[:12]
    drop = _pg_creer(nom)
    url = admin.set(database=nom).render_as_string(hide_password=False)       # rôle de KERYX_TEST_PG_URL
    try:
        engine = make_engine(url)
        with engine.connect() as c:
            assert roles_pg.contournement(c) == ["SUPERUSER", "BYPASSRLS"]
        engine.dispose()
        reglages = Settings(database_url=url, database_url_migrations=None, secret_key=SECRET_KEY,
                            auto_create_schema=True, cookie_secure=False, web_dist=str(tmp_path / "x"),
                            attachments_dir=str(tmp_path / "pj"), taches="aucune")
        with caplog.at_level("ERROR", logger="keryx"):
            app = create_app(reglages)
        assert "CLOISONNEMENT AFFAIBLI" in caplog.text and "SUPERUSER" in caplog.text
        assert TestClient(app).get("/healthz").status_code == 200              # le démarrage n'est pas refusé
        app.state.engine.dispose()
        assert cli._roles_base(reglages, True) == 1
        assert "DÉFAUT : le rôle PostgreSQL de KERYX_DATABASE_URL a l'attribut SUPERUSER" in capsys.readouterr().err
        assert cli._roles_base(reglages, False) == 0                           # sans --etat : le conteneur démarre
    finally:
        gc.collect()
        drop()


@postgresql
def test_f4_role_ordinaire_rien_a_signaler(tmp_path, caplog, capsys):
    url, drop = _pg_database()                                                 # un seul rôle, sans attribut
    try:
        reglages = Settings(database_url=url, database_url_migrations=None, secret_key=SECRET_KEY,
                            auto_create_schema=True, cookie_secure=False, web_dist=str(tmp_path / "x"),
                            attachments_dir=str(tmp_path / "pj"), taches="aucune")
        with caplog.at_level("ERROR", logger="keryx"):
            app = create_app(reglages)
        app.state.engine.dispose()
        assert "CLOISONNEMENT AFFAIBLI" not in caplog.text
        assert cli._roles_base(reglages, True) == 0 and "DÉFAUT" not in capsys.readouterr().err
    finally:
        gc.collect()
        drop()


def test_f4_sans_objet_sous_sqlite(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path}/s.db")
    with engine.connect() as c:
        assert roles_pg.contournement(c) == []
    engine.dispose()


# ---------------------------------------------------------------------------------------------- F8
def test_f8_bail_non_renouvele_jusqu_a_son_echeance_le_passage_est_averti(app, settings, db, monkeypatch):
    """Le processus A ne peut plus renouveler son bail (base injoignable de lui seul) : à l'échéance, son passage
    est averti par son signal d'arrêt et finit en erreur, pendant que B reprend la tâche."""
    S = app.state.SessionLocal
    dans_a, vus = threading.Event(), {}

    def travail_a(p):
        dans_a.set()
        vus["averti"] = p.arret.wait(10)                 # une unité de travail, puis lecture du signal
        vus["bail_perdu"] = p.bail_perdu

    ea = taches.Executeur(S, settings, [taches.Tache("essai-f8", travail_a, 60)], role="worker-A")
    eb = taches.Executeur(S, settings, [taches.Tache("essai-f8", lambda p: None, 60)], role="worker-B")
    ea.bail_s = eb.bail_s = 0.9
    vrai = taches.renouveler

    def renouveler(SessionLocal, nom, jeton, bail_s):
        if threading.current_thread().name == "taches-baux" and jeton == ea._baux.get(nom):
            raise OperationalError("UPDATE", {}, Exception("base injoignable depuis A"))
        return vrai(SessionLocal, nom, jeton, bail_s)
    monkeypatch.setattr(taches, "renouveler", renouveler)
    res = {}
    fa = threading.Thread(target=lambda: res.update(a=ea.passe(ea.taches["essai-f8"])[0]))
    fa.start()
    try:
        assert dans_a.wait(5)
        assert eb.passe(eb.taches["essai-f8"])[0] == "occupee"                 # bail tenu : B saute
        time.sleep(1.3)                                                        # le bail de A expire sans renouvellement
        assert eb.passe(eb.taches["essai-f8"])[0] == "faite"                   # B reprend
        fa.join(5)
    finally:
        ea._fin_gardien.set()
        eb._fin_gardien.set()
    assert not fa.is_alive() and vus == {"averti": True, "bail_perdu": True}
    assert res["a"] == "erreur"                                                # jamais « faite »
    db.rollback()
    ligne = db.get(TacheFond, "essai-f8")
    # A, averti, a rendu son bail en erreur avant que B le prenne ; ou B l'a repris avant, et le résultat tardif de
    # A n'a rien inscrit. Dans les deux cas, le passage de A n'est jamais compté comme réussi.
    assert (ligne.reprises, ligne.executions, ligne.echecs) in {(0, 2, 1), (1, 1, 0)}
    assert ligne.derniere_erreur in ("BailPerdu", None)


def test_f8_bail_repris_par_un_autre_processus_le_passage_est_averti(app, settings, db):
    """Renouvellement refusé (le bail a expiré puis a été repris) : même signal."""
    S = app.state.SessionLocal
    dans_a, vus = threading.Event(), {}

    def travail_a(p):
        dans_a.set()
        vus["averti"], vus["bail_perdu"] = p.arret.wait(10), p.bail_perdu

    ea = taches.Executeur(S, settings, [taches.Tache("essai-f8b", travail_a, 60)], role="worker-A")
    ea.bail_s = 0.9
    res = {}
    fa = threading.Thread(target=lambda: res.update(a=ea.passe(ea.taches["essai-f8b"])))
    fa.start()
    try:
        assert dans_a.wait(5)
        with S() as s:                                   # bail de A tenu pour expiré, repris par un autre processus
            s.execute(update(TacheFond).where(TacheFond.nom == "essai-f8b").values(bail_expire_at=None, jeton=None))
            s.commit()
        assert taches.prendre(S, "essai-f8b", "worker-B", 30) is not None
        fa.join(5)
    finally:
        ea._fin_gardien.set()
    assert not fa.is_alive() and vus == {"averti": True, "bail_perdu": True}
    etat, p = res["a"]
    assert etat == "erreur" and p.erreur == "BailPerdu"


def test_f8_arret_du_processus_toujours_vu_par_le_passage(app, settings):
    vus, dans = {}, threading.Event()

    def travail(p):
        dans.set()
        vus["averti"], vus["bail_perdu"] = p.arret.wait(10), p.bail_perdu

    ex = taches.Executeur(app.state.SessionLocal, settings, [taches.Tache("essai-f8c", travail, 60)], role="api")
    fil = threading.Thread(target=lambda: vus.update(etat=ex.passe(ex.taches["essai-f8c"])[0]))
    fil.start()
    assert dans.wait(5)
    ex.arreter(5)
    fil.join(5)
    assert vus == {"averti": True, "bail_perdu": False, "etat": "faite"}


# ---------------------------------------------------------------------------------------------- F14
def test_f14_install_lit_la_dispense_de_signature_avant_de_vider_l_environnement(tmp_path):
    """install.sh retire de son environnement toutes les variables KERYX_* avant de lancer docker compose :
    KERYX_VERIFIER_SIGNATURE doit être recopiée avant, comme les autres réponses données en variables."""
    script = (KIT / "install.sh").read_text(encoding="utf-8")
    debut, fin = script.index("D_MODE=${KERYX_HTTPS_MODE:-}"), script.index("# ---", script.index('    unset "$v"'))
    purge = script[debut:fin]
    assert "D_SIGNATURE=${KERYX_VERIFIER_SIGNATURE:-oui}" in purge
    assert purge.index("D_SIGNATURE=") < purge.index("for v in $(env")
    suite = script[fin:]
    assert 'case "$D_SIGNATURE" in' in suite
    assert "${KERYX_VERIFIER_SIGNATURE" not in suite                           # plus aucune lecture après la purge
    # Les lignes du script, rejouées telles quelles : la valeur de l'appelant survit à la purge.
    essai = tmp_path / "essai.sh"
    essai.write_text("set -eu\n" + purge + '\necho "signature=$D_SIGNATURE reste=${KERYX_VERIFIER_SIGNATURE:-vide}"\n',
                     encoding="utf-8")
    for valeur, attendu in (("non", "non"), (None, "oui")):
        env = {"PATH": os.environ["PATH"], "KERYX_DOMAIN": "x.example"}
        if valeur:
            env["KERYX_VERIFIER_SIGNATURE"] = valeur
        r = subprocess.run(["sh", str(essai)], env=env, capture_output=True, text=True, timeout=20)
        assert r.stdout.strip() == f"signature={attendu} reste=vide", r.stdout + r.stderr


# ---------------------------------------------------------------------------------------------- F15
@pytest.mark.parametrize("variable, valeur", [
    ("KERYX_BACKUP_KEEP", "0"), ("KERYX_BACKUP_KEEP", "abc"), ("KERYX_BACKUP_KEEP", "-1"), ("KERYX_BACKUP_KEEP", "08"),
    ("KERYX_BACKUP_INTERVAL_S", "0"), ("KERYX_BACKUP_INTERVAL_S", "1h"),
])
def test_f15_sauvegarde_refuse_de_demarrer_sur_un_reglage_qui_viderait_ou_emballerait(tmp_path, variable, valeur):
    """KERYX_BACKUP_KEEP=0 supprimait toutes les archives, celle qui venait d'être faite comprise, en laissant le
    conteneur « sain ». Le script s'arrête avant toute sauvegarde et toute suppression."""
    faux = tmp_path / "bin"
    faux.mkdir()
    temoin = tmp_path / "python-appele"
    (faux / "python").write_text(f"#!/bin/sh\n: > {temoin}\nexit 1\n", encoding="utf-8")
    (faux / "python").chmod(0o755)
    r = subprocess.run(["sh", str(KIT / "sauvegarde.sh")], capture_output=True, text=True, timeout=20,
                       env={"PATH": f"{faux}:{os.environ['PATH']}", variable: valeur})
    assert r.returncode == 64 and f"{variable}=« {valeur} »" in r.stderr and "entier supérieur ou égal à 1" in r.stderr
    assert not temoin.exists()


def test_f15_purge_garde_les_n_dernieres_archives(tmp_path):
    """La purge du script, rejouée dans un dossier jetable avec une valeur admise : les N plus récentes restent."""
    script = (KIT / "sauvegarde.sh").read_text(encoding="utf-8")
    ligne = next(x for x in script.splitlines() if 'ls -1 "$DEST"/keryx-*.kxb' in x)
    assert 'tail -n +"$((GARDER + 1))"' in ligne
    for jour in ("20", "21", "22", "23"):
        (tmp_path / f"keryx-202612{jour}T000000Z.kxb").touch()
    essai = f'DEST={tmp_path}\nGARDER=2\n{ligne.strip()}\n    rm -f "$ancien"\ndone\n'
    subprocess.run(["sh", "-c", essai], check=True, timeout=20)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["keryx-20261222T000000Z.kxb", "keryx-20261223T000000Z.kxb"]


# ---------------------------------------------------------------------------------------------- F17, F18
def test_f17_montage_des_points_de_controle_prevu_aussi_pour_le_worker():
    compose = (KIT / "docker-compose.yml").read_text(encoding="utf-8")
    services = {nom: compose[compose.index(f"\n  {nom}:\n"):] for nom in ("keryx", "worker")}
    for nom, texte in services.items():
        bloc = texte[:texte.index("\n    networks:")]
        assert "#- /chemin/hors/de/la/base:/var/lib/keryx-controle" in bloc, nom


def test_f18_site_keycloak_refuse_les_parametres_de_matrice_avant_le_filtre_d_administration():
    """« /realms/master;x=1/… » ne correspond pas au filtre « path /realms/master/* » : tout chemin qui porte un
    « ; » est refusé avant. (Comportement vérifié avec l'image Caddy du kit : 400 pour « ; » et « %3B ».)"""
    site = (KIT / "caddy" / "sso-actif.caddy").read_text(encoding="utf-8")
    assert "\t@matrice path_regexp ;\n\trespond @matrice 400\n" in site
    assert site.index("respond @matrice 400") < site.index("@console {") < site.index("reverse_proxy keycloak:8080")
    assert "path /admin /admin/* /realms/master /realms/master/*" in site
