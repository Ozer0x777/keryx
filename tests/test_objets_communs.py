"""Objets communs à tous les clients : écriture réservée à qui couvre tous les clients (ADR-0041, décision 2).
Un modèle de réponse sans client, la table de correspondance MITRE et le référentiel ATT&CK ne s'écrivent que par un
manager affecté à tous les clients (et par l'Admin pour MITRE). [PDIS IV.3.8.g ; PRIS IV.3.d]"""
import json

from sqlalchemy import select

from keryx.models import AuditEntry, MitreMapping, Template, Tenant

from .conftest import creer_compte, login

MODELE = {"kind": "commentaire", "name": "Accusé de réception", "body_html": "<p>Pris en charge</p>"}
CORRESPONDANCE = {"technique": "T1078", "name": "Valid Accounts", "tactic": "Persistence", "rule_id": "100300"}
STIX = {"type": "bundle", "objects": [{
    "type": "attack-pattern", "name": "Valid Accounts",
    "external_references": [{"source_name": "mitre-attack", "external_id": "T1078"}],
    "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "persistence"}]}]}


def _stix():
    return {"file": ("a.json", json.dumps(STIX).encode(), "application/json")}


def _refus(r):
    """Refus au format des erreurs de l'API (RFC 9457), qui dit pourquoi."""
    assert r.status_code == 403, r.text
    assert r.headers["content-type"].startswith("application/problem+json")
    corps = r.json()
    assert corps["status"] == 403 and corps["title"] and "affecté à tous les clients" in corps["detail"]


def test_manager_de_tous_les_clients_ecrit_les_objets_communs(app, db, world):
    m = login(app, db, "manager")
    assert m.get("/api/v1/me").json()["tous_clients"] is True
    r = m.post("/api/v1/templates", json=MODELE)
    assert r.status_code == 201, r.text
    assert m.delete(f"/api/v1/templates/{r.json()['id']}").status_code == 200
    r = m.post("/api/v1/mitre/mappings", json=CORRESPONDANCE)
    assert r.status_code == 201, r.text
    assert m.delete(f"/api/v1/mitre/mappings/{r.json()['id']}").status_code == 200
    assert m.post("/api/v1/mitre/import", files=_stix()).status_code == 200


def test_manager_limite_n_ecrit_pas_les_modeles_communs(app, db, world):
    creer_compte(app, db, "manager_acme", "manager", [world["tenants"]["ACME"]])
    commun = login(app, db, "manager").post("/api/v1/templates", json=MODELE).json()["id"]
    m = login(app, db, "manager_acme")
    assert m.get("/api/v1/me").json()["tous_clients"] is False
    _refus(m.post("/api/v1/templates", json=MODELE))
    _refus(m.delete(f"/api/v1/templates/{commun}"))
    # Il lit et emploie toujours le modèle commun, et garde ses modèles propres à ses clients.
    assert [x["id"] for x in m.get("/api/v1/templates").json()["items"]] == [commun]
    r = m.post("/api/v1/templates", json={**MODELE, "name": "Propre à ACME", "client": "ACME"})
    assert r.status_code == 201, r.text
    assert m.post("/api/v1/templates", json={**MODELE, "client": "DELTA"}).status_code == 422
    assert m.delete(f"/api/v1/templates/{r.json()['id']}").status_code == 200
    db.rollback()
    assert db.get(Template, commun) is not None
    # Aucune écriture refusée n'est inscrite au journal comme faite.
    faites = db.scalars(select(AuditEntry).where(AuditEntry.actor == "manager_acme",
                                                 AuditEntry.action.like("template.%"))).all()
    assert sorted(e.action for e in faites) == ["template.create", "template.delete"]
    assert all(e.tenant_id == world["tenants"]["ACME"].id for e in faites)


def test_modele_commun_ancien_d_un_manager_limite(app, db, world):
    """Un modèle commun créé avant la règle par un manager limité ne se retire plus par son auteur."""
    creer_compte(app, db, "manager_acme", "manager", [world["tenants"]["ACME"]])
    ancien = Template(tenant_id=None, kind="commentaire", name="Ancien", body_html="<p>x</p>", created_by="manager_acme")
    db.add(ancien); db.commit()
    _refus(login(app, db, "manager_acme").delete(f"/api/v1/templates/{ancien.id}"))
    assert login(app, db, "manager").delete(f"/api/v1/templates/{ancien.id}").status_code == 200


def test_analyste_et_modeles_communs(app, db, world):
    commun = login(app, db, "manager").post("/api/v1/templates", json=MODELE).json()["id"]
    a = login(app, db, "analyst_acme")
    assert a.post("/api/v1/templates", json=MODELE).status_code == 403
    assert a.delete(f"/api/v1/templates/{commun}").status_code == 403
    assert a.get("/api/v1/me").json()["tous_clients"] is False


def test_manager_limite_lit_la_table_mitre_sans_l_ecrire(app, db, world):
    creer_compte(app, db, "manager_acme", "manager", [world["tenants"]["ACME"]])
    m = login(app, db, "manager_acme")
    lignes = m.get("/api/v1/mitre/mappings")
    assert lignes.status_code == 200 and len(lignes.json()["items"]) == 1
    assert m.get("/api/v1/mitre/suggestions").status_code == 200
    _refus(m.post("/api/v1/mitre/mappings", json=CORRESPONDANCE))
    _refus(m.delete(f"/api/v1/mitre/mappings/{lignes.json()['items'][0]['id']}"))
    _refus(m.post("/api/v1/mitre/import", files=_stix()))
    db.rollback()
    assert db.scalars(select(MitreMapping)).one().technique_id == "T1110"
    assert not db.scalars(select(AuditEntry).where(AuditEntry.actor == "manager_acme",
                                                   AuditEntry.action.like("mitre.%"))).all()


def test_admin_tient_la_table_mitre(app, db, world):
    a = login(app, db, "admin")
    assert a.get("/api/v1/me").json()["tous_clients"] is False       # indicateur du manager ; l'Admin passe par son rôle
    r = a.post("/api/v1/mitre/mappings", json=CORRESPONDANCE)
    assert r.status_code == 201, r.text
    assert a.delete(f"/api/v1/mitre/mappings/{r.json()['id']}").status_code == 200
    assert a.post("/api/v1/mitre/import", files=_stix()).status_code == 200
    assert a.post("/api/v1/templates", json=MODELE).status_code == 403    # pas de modèle pour l'Admin


def test_un_nouveau_client_retire_le_droit_jusqu_a_l_affectation(app, db, world):
    """« Tous les clients » se lit au moment de l'action : un client ajouté, auquel le manager n'est pas encore affecté,
    lui retire l'écriture des objets communs ; l'affectation par l'Admin la lui rend."""
    m = login(app, db, "manager")
    assert m.post("/api/v1/templates", json=MODELE).status_code == 201
    gamma = Tenant(key="GAMMA", name="Gamma Énergie")
    db.add(gamma); db.commit()
    assert m.get("/api/v1/me").json()["tous_clients"] is False
    _refus(m.post("/api/v1/templates", json={**MODELE, "name": "Autre"}))
    _refus(m.post("/api/v1/mitre/mappings", json=CORRESPONDANCE))
    world["users"]["manager"].tenants.append(gamma)
    db.commit()
    assert m.get("/api/v1/me").json()["tous_clients"] is True
    assert m.post("/api/v1/templates", json={**MODELE, "name": "Autre"}).status_code == 201
