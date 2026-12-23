"""Réception des alertes contre un vrai Wazuh 5 (ADR-0047), facultatif : ignoré sans KERYX_TEST_WAZUH5 (adresse de
l'indexeur, par exemple https://localhost:19200) et KERYX_TEST_WAZUH5_ALERTES (« identifiant:mot de passe » du compte
de lecture restreint : lecture seule de wazuh-findings-v5-* et wazuh-events-v5-*). Conteneurs jetables
`wazuh/wazuh-indexer:5.0.0` et `wazuh/wazuh-manager:5.0.0`.

Autres variables : KERYX_TEST_WAZUH5_CA (fichier de l'autorité), KERYX_TEST_WAZUH5_GROUPE (groupe d'agents dont
l'indexeur contient des findings de moins de 24 h, « acme » par défaut ; il doit aussi en contenir d'un autre groupe
pour que le cloisonnement soit éprouvé), KERYX_TEST_WAZUH5_API et KERYX_TEST_WAZUH5_API_COMPTE (adresse et compte de
l'API d'un manager 5, pour le relevé du parc).

Rejoue le code de Keryx de bout en bout : réglage par l'Admin, lecture des findings, tickets, dédoublonnage, contexte.
"""
import json
import os

import pytest
from sqlalchemy import select

from keryx import wazuh_agents as wa
from keryx import wazuh_context as wz
from keryx import wazuh_findings
from keryx.api import create_app
from keryx.models import RawAlert, Tenant, Ticket

from .conftest import login

URL, COMPTE = os.environ.get("KERYX_TEST_WAZUH5"), os.environ.get("KERYX_TEST_WAZUH5_ALERTES")
GROUPE = os.environ.get("KERYX_TEST_WAZUH5_GROUPE", "acme")
API, API_COMPTE = os.environ.get("KERYX_TEST_WAZUH5_API"), os.environ.get("KERYX_TEST_WAZUH5_API_COMPTE")


def _ca() -> str | None:
    chemin = os.environ.get("KERYX_TEST_WAZUH5_CA")
    return open(chemin).read() if chemin else None


@pytest.mark.skipif(not (URL and COMPTE), reason="KERYX_TEST_WAZUH5 et KERYX_TEST_WAZUH5_ALERTES non définis")
def test_findings_reels_lus_de_bout_en_bout(settings, db, request):
    settings.wazuh_allow_loopback = True
    settings.wazuh5_fenetre_s = 86400
    app = create_app(settings)
    world = request.getfixturevalue("world")
    ident, _, secret = COMPTE.partition(":")
    adm = login(app, db, "admin")
    r = adm.patch("/api/v1/admin/clients/ACME", json={
        "wazuh_indexer_url": URL, "wazuh_indexer_user": ident, "wazuh_indexer_password": secret,
        **({"wazuh_ca_pem": _ca()} if _ca() else {"wazuh_tls_verify": False}),
        "wazuh_indexer_source": f"groupe:{GROUPE}", "wazuh5_ingestion": True})
    assert r.status_code == 200, r.text
    tid = world["tenants"]["ACME"].id
    bilan = wazuh_findings.relever_client(app.state.SessionLocal, settings, app.state.box, tid)
    assert "erreur" not in bilan and bilan["created"] + bilan["merged"] >= 1 and bilan["rejetes"] == 0, bilan
    assert bilan["hors_source"] == 0                       # la requête est bornée : l'indexeur n'a rendu que ce groupe
    db.rollback()
    tickets = db.scalars(select(Ticket).order_by(Ticket.seq)).all()
    assert tickets and all(t.format_alerte == "5" and t.rule_niveau in ("medium", "high", "critical") for t in tickets)
    assert all(t.criticite_initiale == {"medium": "Faible", "high": "Moyenne", "critical": "Critique"}[t.rule_niveau]
               for t in tickets)
    brutes = db.scalars(select(RawAlert)).all()
    assert brutes and all(b.tenant_id == tid and b.wazuh_id for b in brutes)
    for b in brutes:
        doc = json.loads(b.payload)
        assert GROUPE in doc["_source"]["wazuh"]["agent"]["groups"] and doc["_index"].startswith(".ds-wazuh-findings-v5-")
    # Second passage : les mêmes findings sont relus, aucun n'est compté deux fois.
    encore = wazuh_findings.relever_client(app.state.SessionLocal, settings, app.state.box, tid)
    assert encore["created"] == 0 and encore["merged"] == 0 and encore["duplicate"] == bilan["lus"]
    db.rollback()
    db.expire_all()
    t = db.get(Tenant, tid)
    assert t.wazuh5_erreur is None and t.wazuh5_lu_at is not None
    # Contexte d'un ticket né d'un finding : événements de wazuh-events-v5-*, bornés à l'agent et au groupe.
    r = login(app, db, "analyst_acme").post(f"/api/v1/tickets/{tickets[0].ref}/wazuh-context", json={"before": 5, "after": 5})
    assert r.status_code == 200, r.text
    document = r.json()["document"]
    assert document["source"]["index_pattern"] == wz.EVENTS_PATTERN and document["alert_entry"]["rule_id"] == tickets[0].rule_id
    assert all(e["agent_id"] == tickets[0].agent_id for e in document["before"] + document["after"])


@pytest.mark.skipif(not (API and API_COMPTE), reason="KERYX_TEST_WAZUH5_API et _API_COMPTE non définis")
def test_parc_releve_sur_un_vrai_manager_5():
    ident, _, secret = API_COMPTE.partition(":")
    cfg = wa.ApiConfig(endpoint=wz.parse_indexer_url(API, True), username=ident, password=secret,
                       tls_verify=bool(_ca()), ca_pem=_ca(), allow_loopback=True)
    snap = wa.fetch(cfg)
    assert wa.version_tuple(snap.manager_version)[0] == 5
    # Plus d'agent 000 ni de nœud par agent en Wazuh 5 : la liste se lit sans le champ node_name.
    assert all(a["agent_id"] != "000" and a["node"] is None for a in snap.agents)
