"""Chemins propres à PostgreSQL (exécutés seulement avec KERYX_TEST_PG_URL, voir scripts/pg_tests.py)."""
import dataclasses
import os
import threading
import time
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import func, select

from keryx import analyse_llm, audit
from keryx.api import create_app
from keryx.db import Base, make_engine
from keryx.models import AnalyseLlm, Comment, RawAlert, Ticket

from .conftest import ALERT_SSH_BRUTEFORCE, _pg_database, ingest, login, session_de_test

pytestmark = pytest.mark.skipif(not os.environ.get("KERYX_TEST_PG_URL"), reason="PostgreSQL requis")
ROOT = Path(__file__).parents[1]


def test_migrations_aller_retour_et_conformite_aux_modeles(monkeypatch):
    url, drop = _pg_database()
    try:
        monkeypatch.setenv("KERYX_DATABASE_URL", url)
        cfg = Config(str(ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(ROOT / "migrations"))
        command.upgrade(cfg, "head")
        engine = make_engine(url)
        with engine.connect() as conn:
            assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []
        engine.dispose()
        command.downgrade(cfg, "base")
        command.upgrade(cfg, "head")  # on peut remonter après être redescendu
    finally:
        import gc
        gc.collect()
        drop()


def test_ingestion_concurrente_ne_cree_qu_un_ticket(app, db, world, alert):
    """Même règle, même agent, 12 requêtes simultanées : le verrou par client évite les doublons."""
    results, errors = [], []

    def send(i):
        payload = alert(ALERT_SSH_BRUTEFORCE)
        payload["id"] = f"concurrent-{i}"
        try:
            results.append(ingest(app, world["keys"]["ACME"], payload).json()["status"])
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=send, args=(i,)) for i in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    assert sorted(results).count("created") == 1 and results.count("merged") == 11
    db.rollback()
    assert db.scalar(select(func.count()).select_from(Ticket)) == 1
    assert db.scalar(select(func.count()).select_from(RawAlert)) == 12
    assert db.scalars(select(Ticket)).one().occurrences == 12


def test_references_sans_doublon_sous_charge(app, db, world, alert):
    """Deux règles différentes en parallèle : les références ACME-n restent uniques et consécutives."""
    def send(i):
        payload = alert(ALERT_SSH_BRUTEFORCE)
        payload["id"] = f"ref-{i}"
        payload["rule"]["id"] = str(7000 + i)
        ingest(app, world["keys"]["ACME"], payload)

    threads = [threading.Thread(target=send, args=(i,)) for i in range(10)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    db.rollback()
    refs = sorted(db.scalars(select(Ticket.ref)).all(), key=lambda r: int(r.split("-")[1]))
    assert refs == [f"ACME-{i}" for i in range(1, 11)]


def _ensemble(*fonctions):
    """Lance les fonctions au même instant, chacune dans son fil ; renvoie leurs résultats dans l'ordre."""
    barriere, sorties = threading.Barrier(len(fonctions)), [None] * len(fonctions)

    def lancer(i, f):
        barriere.wait()
        sorties[i] = f()
    fils = [threading.Thread(target=lancer, args=(i, f)) for i, f in enumerate(fonctions)]
    [f.start() for f in fils]
    [f.join() for f in fils]
    return sorties


def _ticket_en_evaluation(app, world, alert, analyste, i, verdict):
    payload = alert(ALERT_SSH_BRUTEFORCE)
    payload["id"] = f"course-{verdict}-{i}"
    payload["agent"] = {"id": f"{i:03d}", "name": f"poste-{verdict[:4]}-{i}"}
    ref = ingest(app, world["keys"]["ACME"], payload).json()["ticket"]
    assert analyste.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation"}).status_code == 200
    assert analyste.post(f"/api/v1/tickets/{ref}/qualification", json={"verdict": verdict}).status_code == 200
    return ref


def test_statut_et_qualification_simultanes_restent_coherents(app, db, world, alert):
    """Passage en réponse et verdict « faux positif » lancés ensemble : le verrou de ligne du ticket les fait passer
    l'un après l'autre, et le second est jugé sur l'état laissé par le premier."""
    an, mg = login(app, db, "analyst_acme"), login(app, db, "manager")
    for i in range(20):
        ref = _ticket_en_evaluation(app, world, alert, an, i, "vrai_positif_avere")
        s, q = _ensemble(lambda: an.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_reponse"}).status_code,   # noqa: B023
                         lambda: mg.post(f"/api/v1/tickets/{ref}/qualification", json={"verdict": "faux_positif"}).status_code)  # noqa: B023
        fiche = an.get(f"/api/v1/tickets/{ref}").json()
        assert (s, q) in ((200, 409), (409, 200)), (s, q)
        if s == 200:
            assert (fiche["status"], fiche["verdict"]) == ("en_reponse", "vrai_positif_avere")
        else:
            assert (fiche["status"], fiche["verdict"]) == ("en_evaluation", "faux_positif")


def test_aucun_commentaire_apres_une_cloture_simultanee(app, db, world, alert):
    an, mg = login(app, db, "analyst_acme"), login(app, db, "manager")
    for i in range(20):
        ref = _ticket_en_evaluation(app, world, alert, an, i, "faux_positif")
        s, c = _ensemble(
            lambda: an.post(f"/api/v1/tickets/{ref}/status",                                             # noqa: B023
                            json={"status": "faux_positif", "reason": "Alerte sans risque, vérifiée."}).status_code,
            lambda: mg.post(f"/api/v1/tickets/{ref}/comments",                                           # noqa: B023
                            json={"body_html": "<p>après la clôture ?</p>", "visible_client": True}).status_code)
        assert s == 200 and c in (201, 409)
        db.rollback()
        t = db.scalars(select(Ticket).where(Ticket.ref == ref)).one()
        commentaires = db.scalars(select(Comment).where(Comment.ticket_id == t.id)).all()
        assert len(commentaires) == (1 if c == 201 else 0)
        assert all(x.created_at <= t.closed_at for x in commentaires)      # accepté seulement avant la clôture
    db.rollback()


def test_double_transition_simultanee_une_seule_passe(app, db, world, alert):
    an, mg = login(app, db, "analyst_acme"), login(app, db, "manager")
    for i in range(10):
        ref = _ticket_en_evaluation(app, world, alert, an, i, "vrai_positif_avere")
        codes = _ensemble(*[lambda c=c: c.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_reponse"}).status_code  # noqa: B023
                            for c in (an, mg)])
        assert sorted(codes) == [200, 409]


def test_file_d_analyses_et_journal_d_audit_sans_interblocage(settings, db, world, alert):
    """Une ingestion (journal d'audit, puis file) et la relance d'un analyste (file) en même temps : les deux
    aboutissent, l'ordre des verrous est le même des deux côtés."""
    app = create_app(dataclasses.replace(settings, llm_actif=True, llm_poll_s=0))
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    S = app.state.SessionLocal
    a, b = session_de_test(S), session_de_test(S)
    try:
        for x in a.scalars(select(AnalyseLlm)).all():
            x.statut = "terminee"                         # la première analyse ne bloque plus une nouvelle mise en file
        a.commit()
        t_a = a.scalars(select(Ticket).where(Ticket.ref == ref)).one()
        t_b = b.scalars(select(Ticket).where(Ticket.ref == ref)).one()
        b.rollback()
        res = {}
        audit.record(a, "wazuh:essai", "ticket.create", "ticket", ref, t_a.tenant_id, {})     # A tient le verrou d'audit

        def relance():
            try:
                res["b"] = analyse_llm.mettre_en_file(b, t_b, "analyst_acme") is not None
                b.commit()
            except Exception as exc:  # noqa: BLE001
                b.rollback()
                res["b"] = exc
        fil = threading.Thread(target=relance)
        fil.start()
        time.sleep(0.5)                                   # B attend maintenant derrière A
        try:
            res["a"] = analyse_llm.mettre_en_file(a, t_a, "systeme") is not None
            a.commit()
        except Exception as exc:  # noqa: BLE001
            a.rollback()
            res["a"] = exc
        fil.join(timeout=30)
        assert not fil.is_alive()
        assert res == {"a": True, "b": False}             # A met en file ; B, passé après, trouve l'analyse en attente
    finally:
        a.close()
        b.close()


def test_ingestion_et_ecritures_simultanees_sur_le_meme_ticket(app, db, world, alert):
    """Alertes fusionnées dans un ticket pendant que l'équipe y écrit : aucun interblocage, aucune erreur."""
    an, mg = login(app, db, "analyst_acme"), login(app, db, "manager")
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    assert an.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation"}).status_code == 200

    def alerte(i):
        payload = alert(ALERT_SSH_BRUTEFORCE)
        payload["id"] = f"melange-{i}"
        return ingest(app, world["keys"]["ACME"], payload).status_code

    for i in range(15):
        codes = _ensemble(lambda: alerte(i),                                                                    # noqa: B023
                          lambda: an.post(f"/api/v1/tickets/{ref}/comments", json={"body_html": f"<p>note {i}</p>"}).status_code,  # noqa: B023
                          lambda: mg.post(f"/api/v1/tickets/{ref}/qualification", json={"impact": f"impact {i}"}).status_code)     # noqa: B023
        assert codes == [200, 201, 200], codes
    db.rollback()
    assert db.scalars(select(Ticket).where(Ticket.ref == ref)).one().occurrences == 16
