"""Ingestion par lots, côté Keryx et côté script Wazuh. [ADR-0048, lot 7 ; PDIS IV.3.8.g]"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from keryx import audit
from keryx.models import RawAlert, Tenant, Ticket

from .conftest import ALERT_CRITICAL, ALERT_SSH_BRUTEFORCE
from .test_review_regressions import _load_script


def _lot(app, cle, alertes, **kw):
    return TestClient(app, **kw).post("/api/v1/ingest/wazuh/lot", json={"alertes": alertes},
                                      headers={"Authorization": f"Bearer {cle}"})


def _a(i, regle=None):
    return {**ALERT_SSH_BRUTEFORCE, "id": f"lot-{i}", "rule": {**ALERT_SSH_BRUTEFORCE["rule"], "id": str(regle or 81000 + i)}}


def test_un_resultat_par_alerte_dans_l_ordre(app, db, world):
    bas = {**_a(3), "rule": {"id": "5", "level": 3, "description": "x"}}
    r = _lot(app, world["keys"]["ACME"], [_a(1), "illisible", _a(1), bas, _a(2, 81001), ALERT_CRITICAL])
    assert r.status_code == 200 and "Retry-After" not in r.headers
    vus = r.json()["resultats"]
    assert [(x["code"], x["status"]) for x in vus] == [
        (201, "created"), (422, "refusee"), (200, "duplicate"), (202, "ignored"), (200, "merged"), (201, "created")]
    assert vus[0]["ticket"] == "ACME-1" and vus[5]["ticket"] == "ACME-2"
    delta = db.scalars(select(Tenant.id).where(Tenant.key == "DELTA")).one()
    assert db.scalars(select(Ticket).where(Ticket.tenant_id == delta)).first() is None
    assert audit.verify_chain(db) == (True, None)


@pytest.mark.parametrize("corps,code", [([], 400), ({"alertes": {}}, 400), ({"alertes": []}, 422),
                                        ({"alertes": [{}] * 101}, 422)])
def test_lot_mal_forme(app, world, corps, code):
    r = TestClient(app).post("/api/v1/ingest/wazuh/lot", json=corps, headers={"Authorization": f"Bearer {world['keys']['ACME']}"})
    assert r.status_code == code


def test_taille_d_une_alerte_et_du_lot(app, world, settings):
    settings.max_alert_bytes = 3000
    r = _lot(app, world["keys"]["ACME"], [{**_a(1), "full_log": "x" * 4000}, _a(2)])
    assert [x["code"] for x in r.json()["resultats"]] == [413, 201]
    r = _lot(app, world["keys"]["ACME"], [{**_a(3), "full_log": "x" * (settings.max_body_bytes + 1)}])
    assert r.status_code == 413


def test_chaque_alerte_compte_dans_le_debit(settings, db, world_etroit):
    app, world = world_etroit
    r = _lot(app, world["keys"]["ACME"], [_a(i) for i in range(5)] + [ALERT_CRITICAL])
    assert [x["code"] for x in r.json()["resultats"]] == [201, 201, 201, 429, 429, 201] and r.headers["Retry-After"] == "30"


@pytest.fixture
def world_etroit(settings, request):
    settings.ingest_client_limit, settings.ingest_reserve = 3, 2
    return request.getfixturevalue("app"), request.getfixturevalue("world")


def test_une_alerte_qui_echoue_ne_bloque_pas_les_suivantes(app, db, world, monkeypatch):
    import keryx.routes_ingestion as module
    vrai = module.ingest_alert
    monkeypatch.setattr(module, "ingest_alert", lambda d, s, t, a, actor: 1 / 0 if a["id"] == "lot-1" else vrai(d, s, t, a, actor=actor))
    r = _lot(app, world["keys"]["ACME"], [_a(0), _a(1), _a(2)])
    assert [x["code"] for x in r.json()["resultats"]] == [201, 500, 201] and "ZeroDivision" not in r.text
    assert len(db.scalars(select(RawAlert)).all()) == 2


# ---------------------------------------------------------------- script du manager
@pytest.fixture
def script(tmp_path, monkeypatch):
    mod = _load_script()
    monkeypatch.setattr(mod, "LOG_FILE", str(tmp_path / "log"))
    monkeypatch.setattr(mod, "SPOOL_DIR", str(tmp_path / "spool"))
    recu = []

    def lancer(repondre):
        class Serveur(BaseHTTPRequestHandler):
            def do_POST(self):
                corps = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                recu.append((self.path, corps))
                code, reponse = repondre(self.path, corps)
                self.send_response(code)
                self.end_headers()
                self.wfile.write(json.dumps(reponse).encode())

            def log_message(self, *a):
                pass
        srv = HTTPServer(("127.0.0.1", 0), Serveur)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        mod.flush_spool(mod.urllib.request.build_opener(mod._NoRedirect()), f"http://127.0.0.1:{srv.server_port}/w", "kx_test")
        srv.shutdown()
        return sorted(json.loads(p.read_text())["id"] for p in (tmp_path / "spool").glob("*.json"))
    return mod, lancer, recu


def test_script_vide_sa_file_par_lots(script):
    mod, lancer, recu = script
    for i in range(4):
        mod.spool(json.dumps({"id": f"a{i}"}).encode())
    reste = lancer(lambda chemin, corps: (200, {"resultats": [{"code": c} for c in (201, 429, 422, 500)]}))
    assert [c for c, _ in recu] == ["/w/lot"] and [a["id"] for a in recu[0][1]["alertes"]] == ["a0", "a1", "a2", "a3"]
    assert reste == ["a1", "a3"]            # limite de débit et erreur interne : gardées ; refus définitif : retiré


def test_script_revient_a_l_envoi_un_par_un(script):
    """Manager mis à jour avant Keryx : la route de lot n'existe pas encore."""
    mod, lancer, recu = script
    for i in range(3):
        mod.spool(json.dumps({"id": f"b{i}"}).encode())
    assert lancer(lambda chemin, corps: (405, {}) if chemin.endswith("/lot") else (201, {"status": "created"})) == []
    assert [c for c, _ in recu] == ["/w/lot", "/w", "/w", "/w"]


def test_script_garde_tout_si_keryx_est_indisponible(script):
    mod, lancer, recu = script
    for i in range(3):
        mod.spool(json.dumps({"id": f"c{i}"}).encode())
    assert lancer(lambda chemin, corps: (503, {})) == ["c0", "c1", "c2"] and len(recu) == 1
