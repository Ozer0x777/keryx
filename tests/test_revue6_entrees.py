"""Correctifs de la revue de la 0.19.0, lot « entrées non fiables et sorties réseau » : bornes de rule.mitre (E2),
archives chiffrées à préfixe (M1), rapports PDF (M8), fiche du ticket (F5), adresse du modèle de langage (F6), titre
dans les webhooks de discussion (F7), analyse d'une alerte à « data » inattendu (F10), import ATT&CK mal formé (F11),
réponses mal formées de Wazuh (F12), webhook à caractère non ASCII (F13)."""
import copy
import dataclasses
import io
import json
import socket
import zipfile

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import select

from keryx import analyse_llm, astreinte, mitre, mitre_stix, sortie_http, wazuh_agents, wazuh_regles, wazuh_regles5
from keryx import attachments as att
from keryx.ids import utcnow
from keryx.models import AnalyseLlm, OnCallChannel, Tenant, Ticket
from keryx.pdf import Pdf
from keryx.sanitize import clean_html

from .conftest import ALERT_SSH_BRUTEFORCE, ingest, login
from .fake_llm import CLE, FakeLlm

REGISTRE = {"description": "Journaux du serveur", "collected_at": "2026-11-20T14:50:00Z",
            "method": "Export via l'agent", "sensitivity": "TLP:AMBER"}


def _doux(app, c) -> TestClient:
    """Même session, mais une exception du serveur devient une réponse 500 au lieu de remonter dans le test."""
    return TestClient(app, raise_server_exceptions=False, cookies=c.cookies, headers=dict(c.headers))


# ------------------------------------------------------------------------------------------------ E2 : rule.mitre
def test_e2_mitre_borne_sans_amplification(app, db, world, alert):
    """1 500 identifiants et 1 500 tactiques dans une alerte de 45 ko : le ticket ne garde qu'une technique et une
    tactique (doublons), pas 47 Mo."""
    a = alert(ALERT_SSH_BRUTEFORCE)
    n = 1500
    a["rule"]["mitre"] = {"id": ["T1110"] * n, "tactic": ["Credential Access"] * n, "technique": []}
    assert ingest(app, world["keys"]["ACME"], a).status_code == 201
    t = db.scalars(select(Ticket)).one()
    assert t.mitre == [{"id": "T1110", "technique": "", "tactics": ["Credential Access"]}] and t.mitre_source == "wazuh"
    rep = login(app, db, "analyst_acme").get("/api/v1/tickets/ACME-1")
    assert rep.status_code == 200 and len(rep.content) < 200_000


def test_e2_mitre_bornes_en_nombre_et_en_longueur():
    ids = [f"T{1000 + i}" for i in range(1500)]
    tactiques = [f"tactique {i} " + "x" * 500 for i in range(1500)]
    noms = ["nom " * 500 for _ in ids]
    out = mitre.from_wazuh({"mitre": {"id": ids, "tactic": tactiques, "technique": noms}})
    assert [m["id"] for m in out] == ids[:mitre.MAX_TECHNIQUES] and mitre.MAX_TECHNIQUES == 20
    assert all(len(m["technique"]) == mitre.MAX_NOM == 200 for m in out)
    assert all(len(m["tactics"]) == mitre.MAX_TACTIQUES == 20 and all(len(x) <= 200 for x in m["tactics"]) for m in out)
    assert len(json.dumps(out)) < 120_000
    # les identifiants invalides ne consomment pas la borne : les vingt premiers valides sont gardés
    out = mitre.from_wazuh({"mitre": {"id": ["x"] * 500 + ids, "tactic": "Impact"}})
    assert [m["id"] for m in out] == ids[:20] and out[0]["tactics"] == ["Impact"]


def test_e2_alerte_wazuh_a_mitre_multiple_gardee(app, db, world, alert):
    """Une vraie alerte Wazuh à plusieurs techniques : chaque technique garde son nom (même rang que son identifiant)
    et la liste des tactiques ; un identifiant ou une tactique répété n'est gardé qu'une fois."""
    a = alert(ALERT_SSH_BRUTEFORCE)
    a["rule"]["mitre"] = {"id": ["T1110.001", "T1021.004", "T1110.001", "T1078"],
                          "tactic": ["Credential Access", "Lateral Movement", "Credential Access", "Defense Evasion",
                                     "Persistence", "Privilege Escalation", "Initial Access"],
                          "technique": ["Password Guessing", "SSH", "Password Guessing", "Valid Accounts"]}
    assert ingest(app, world["keys"]["ACME"], a).status_code == 201
    t = db.scalars(select(Ticket)).one()
    tactiques = ["Credential Access", "Lateral Movement", "Defense Evasion", "Persistence", "Privilege Escalation",
                 "Initial Access"]
    assert t.mitre == [{"id": "T1110.001", "technique": "Password Guessing", "tactics": tactiques},
                       {"id": "T1021.004", "technique": "SSH", "tactics": tactiques},
                       {"id": "T1078", "technique": "Valid Accounts", "tactics": tactiques}]
    assert t.mitre_source == "wazuh"
    fiche = login(app, db, "analyst_acme").get("/api/v1/tickets/ACME-1").json()
    assert fiche["mitre"] == ["T1110.001", "T1021.004", "T1078"]

