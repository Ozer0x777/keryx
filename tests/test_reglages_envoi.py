"""Envoi par Keryx du fichier de règles au manager Wazuh 4.x (ADR-0040, lot 8 ; PDIS IV.2.1.m, n, o, IV.3.8.g) :
manager dédié seulement, compte d'écriture distinct et accord écrit, dépôt testé par le rejeu des alertes conservées
(logtest) avant tout rechargement, fichier précédent remis si l'essai échoue, rechargement décidé par un manager, retour
arrière en un clic. Le manager est le faux manager local (tests/fake_wazuh_api.py) : le comportement de Wazuh qu'il imite
a été relevé sur un manager 4.14.10 (keryx/wazuh_regles.py)."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from keryx.api import create_app
from keryx.ids import utcnow
from keryx.models import AuditEntry, EnvoiRegles, Reglage, Tenant

from .conftest import login
from .fake_wazuh_api import FakeWazuhApi
from .test_reglages import REGLE, _creer, _statut, _tickets

ECR_USER, ECR_PASSWORD = "keryx-regles", "S3cret-ecriture-regles!"
ACCORD = "Accord écrit du 20/12/2026, réf. ACME-2026-17"
ANCIEN = '<group name="local,"><rule id="110999" level="3"><if_sid>1</if_sid><description>ancien</description></rule></group>\n'


@pytest.fixture
def wapi(tmp_path):
    d = tmp_path / "api"
    d.mkdir()
    fake = FakeWazuhApi(d).start()
    fake.version, fake.logtest_regle, fake.logtest_niveau = "4.14.10", REGLE, 10
    fake.comptes[ECR_USER] = ECR_PASSWORD
    yield fake
    fake.stop()


@pytest.fixture
def papp(settings):
    settings.wazuh_allow_loopback = True
    return create_app(settings)


def _configurer(adm, fake, **extra):
    r = adm.patch("/api/v1/admin/clients/ACME", json={
        "wazuh_api_url": fake.url, "wazuh_ca_pem": fake.ca_pem, "wazuh_regles_accord": ACCORD,
        "wazuh_regles_user": ECR_USER, "wazuh_regles_password": ECR_PASSWORD, **extra})
    assert r.status_code == 200, r.text
    return adm


def _pret(app, db, world, alert, fake):
    """Trois tickets (srv-001 à srv-003), une exception validée sur srv-002, manager dédié et compte configuré."""
    _tickets(app, world, alert, n=3)
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    assert _creer(a, definition={"agents": ["srv-002"]}).status_code == 201
    assert _statut(a, "ACME-R1", "propose").status_code == 200
    assert _statut(m, "ACME-R1", "valide").status_code == 200
    adm = _configurer(login(app, db, "admin"), fake)
    assert m.put("/api/v1/politique/ACME", json={"wazuh_manager_dedie": True}).status_code == 200
    return a, m, adm


def test_compte_d_ecriture_par_l_admin(papp, db, world, wapi):
    adm = login(papp, db, "admin")
    r = adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_api_url": wapi.url, "wazuh_ca_pem": wapi.ca_pem,
                                                      "wazuh_regles_user": ECR_USER, "wazuh_regles_password": ECR_PASSWORD})
    assert r.status_code == 422 and "accord" in r.text                      # accord écrit du client exigé
    _configurer(adm, wapi)
    c = next(x for x in adm.get("/api/v1/admin/clients").json()["items"] if x["key"] == "ACME")
    assert c["wazuh_regles_credentials_set"] and c["wazuh_regles_accord"] == ACCORD
    assert ECR_PASSWORD not in str(c) and ECR_USER not in str(c)
    db.rollback()
    e = db.scalars(select(AuditEntry).where(AuditEntry.action == "client.update").order_by(AuditEntry.seq.desc())).first()
    assert e.details["wazuh"]["identifiants_regles"] == "definis" and ECR_PASSWORD not in str(e.details)
    # Accord retiré, puis adresse changée : le compte d'écriture est effacé.
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_regles_accord": ""}).status_code == 200
    assert not next(x for x in adm.get("/api/v1/admin/clients").json()["items"] if x["key"] == "ACME")["wazuh_regles_credentials_set"]
    _configurer(adm, wapi)
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_api_url": "https://127.0.0.2:55000"}).status_code == 200
    assert not next(x for x in adm.get("/api/v1/admin/clients").json()["items"] if x["key"] == "ACME")["wazuh_regles_credentials_set"]


def test_envoi_essai_rechargement_et_retour(papp, db, world, alert, wapi):
    _tickets(papp, world, alert, n=3)
    a, m = login(papp, db, "analyst_acme"), login(papp, db, "manager")
    assert _creer(a, definition={"agents": ["srv-002"]}).status_code == 201
    assert _statut(a, "ACME-R1", "propose").status_code == 200
    assert _statut(m, "ACME-R1", "valide").status_code == 200
    _configurer(login(papp, db, "admin"), wapi)
    # Manager tenu pour partagé tant qu'il n'est pas déclaré dédié : rien n'est envoyé.
    e = a.get("/api/v1/envoi-regles/ACME").json()
    assert not e["disponible"] and "partagé" in e["raisons"][0] and e["accord"] == ACCORD
    assert m.post("/api/v1/envoi-regles/ACME").status_code == 409
    assert m.put("/api/v1/politique/ACME", json={"wazuh_manager_dedie": True}).status_code == 200
    assert a.get("/api/v1/envoi-regles/ACME").json()["disponible"]
    assert a.post("/api/v1/envoi-regles/ACME").status_code == 403            # un manager envoie
    r = m.post("/api/v1/envoi-regles/ACME")
    assert r.status_code == 201, r.text
    v = r.json()
    assert v["statut"] == "depose" and v["precedent_absent"] and v["reglages"] == ["ACME-R1"]
    es = v["essai"]
    assert es["ko"] == 0 and es["ok"] == es["rejouees"] == 3 and es["sans_alerte"] == []
    assert {(d["agent"], d["vise"], d["verdict"]) for d in es["details"]} == {
        ("srv-002", True, "ok"), ("srv-001", False, "ok"), ("srv-003", False, "ok")}
    assert next(d for d in es["details"] if d["vise"])["regle_obtenue"] == "110000"
    fichier = a.get("/api/v1/fichier-regles/ACME").json()
    assert wapi.fichiers["keryx_ACME.xml"] == fichier["contenu"] and v["sha256"] == fichier["sha256"]
    assert wapi.rechargements == 0                                          # rien n'est rechargé sans décision
    assert a.get("/api/v1/reglages/ACME-R1").json()["statut"] == "valide"
    assert any(x["path"].startswith("/logtest/sessions/") and x["method"] == "DELETE" for x in wapi.requests)
    # Rechargement décidé par un manager : les réglages validés du fichier sont déclarés déployés.
    assert a.post(f"/api/v1/envoi-regles/ACME/{v['id']}/recharger").status_code == 403
    rc = m.post(f"/api/v1/envoi-regles/ACME/{v['id']}/recharger")
    assert rc.status_code == 200, rc.text
    assert rc.json()["statut"] == "recharge" and rc.json()["deployes"] == ["ACME-R1"] and wapi.rechargements == 1
    f = a.get("/api/v1/reglages/ACME-R1").json()
    version = f"keryx_ACME.xml {v['sha256'][:12]}"
    assert f["statut"] == "deploye" and f["version_regles"] == version and f["historique"][-1]["details"]["envoi"] == v["id"]
    db.rollback()
    assert db.get(Tenant, world["tenants"]["ACME"].id).version_regles == version
    assert a.get("/api/v1/envoi-regles/ACME").json()["a_jour"]
    assert m.post(f"/api/v1/envoi-regles/ACME/{v['id']}/recharger").status_code == 409   # déjà rechargé
    # Retour arrière en un clic : fichier retiré (il n'existait pas), règles rechargées, réglage revenu en « validé ».
    an = m.post(f"/api/v1/envoi-regles/ACME/{v['id']}/annuler")
    assert an.status_code == 200, an.text
    assert an.json()["statut"] == "annule" and "keryx_ACME.xml" not in wapi.fichiers and wapi.rechargements == 2
    f = a.get("/api/v1/reglages/ACME-R1").json()
    assert f["statut"] == "valide" and "Retour arrière" in f["historique"][-1]["details"]["motif"]
    assert m.post(f"/api/v1/envoi-regles/ACME/{v['id']}/annuler").status_code == 409
    db.rollback()
    actions = [x.action for x in db.scalars(select(AuditEntry).where(AuditEntry.action.like("reglage.%_wazuh")))]
    assert actions == ["reglage.envoi_wazuh", "reglage.recharge_wazuh", "reglage.retour_wazuh"]


def test_essai_refuse_le_fichier_precedent_est_remis(papp, db, world, alert, wapi):
    a, m, _ = _pret(papp, db, world, alert, wapi)
    wapi.fichiers["keryx_ACME.xml"] = ANCIEN
    wapi.mode = "ignore_fichier"               # le rejeu ne voit pas la règle déposée : l'exception ne s'applique pas
    v = m.post("/api/v1/envoi-regles/ACME").json()
    assert v["statut"] == "refuse" and v["essai"]["ko"] == 1 and "remis" in v["message"]
    assert wapi.fichiers["keryx_ACME.xml"] == ANCIEN
    assert m.post(f"/api/v1/envoi-regles/ACME/{v['id']}/recharger").status_code == 409
    # Essai réussi : l'ancien contenu est gardé pour le retour arrière ; sans droit de rechargement, Keryx le dit.
    wapi.mode = "ok"
    v = m.post("/api/v1/envoi-regles/ACME").json()
    assert v["statut"] == "depose" and not v["precedent_absent"] and wapi.fichiers["keryx_ACME.xml"] != ANCIEN
    wapi.mode = "droits_rechargement"
    rc = m.post(f"/api/v1/envoi-regles/ACME/{v['id']}/recharger")
    assert rc.status_code == 409 and "à la main" in rc.json()["detail"]
    assert a.get("/api/v1/envoi-regles/ACME").json()["envois"][0]["statut"] == "depose"
    wapi.mode = "ok"
    assert m.post(f"/api/v1/envoi-regles/ACME/{v['id']}/annuler").json()["statut"] == "annule"
    assert wapi.fichiers["keryx_ACME.xml"] == ANCIEN and wapi.rechargements == 0


def test_refus_wazuh5_droits_et_verrou(papp, db, world, alert, wapi):
    a, m, adm = _pret(papp, db, world, alert, wapi)
    wapi.version = "5.0.0"
    v = m.post("/api/v1/envoi-regles/ACME").json()
    assert v["statut"] == "erreur" and "Wazuh 4.x" in v["message"] and "keryx_ACME.xml" not in wapi.fichiers
    wapi.version, wapi.mode = "4.14.10", "droits_regles"
    v = m.post("/api/v1/envoi-regles/ACME").json()
    assert v["statut"] == "erreur" and "rules:read" in v["message"]
    wapi.mode = "ok"
    # Un envoi en cours bloque le suivant ; resté en cours plus de 10 minutes, il est libéré.
    db.rollback()
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    db.add(EnvoiRegles(tenant_id=t.id, verrou=t.id, statut="en_cours", par="manager", fichier="keryx_ACME.xml",
                       sha256="0" * 64, reglages=[], essai={}, deployes=[]))
    db.commit()
    assert m.post("/api/v1/envoi-regles/ACME").status_code == 409
    vieux = db.scalars(select(EnvoiRegles).where(EnvoiRegles.statut == "en_cours")).one()
    vieux.updated_at = utcnow() - timedelta(minutes=11)
    db.commit()
    assert m.post("/api/v1/envoi-regles/ACME").json()["statut"] == "depose"
    db.rollback()
    db.expire_all()
    assert db.get(EnvoiRegles, vieux.id).statut == "erreur"
    # Manager partagé (groupe d'agents) : refusé, même déclaré dédié.
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_api_group": "acme"}).status_code == 200
    assert m.post("/api/v1/envoi-regles/ACME").status_code == 409


def test_cloisonnement(papp, db, world, alert, wapi):
    a, m, adm = _pret(papp, db, world, alert, wapi)
    v = m.post("/api/v1/envoi-regles/ACME").json()
    d = login(papp, db, "analyst_delta")
    assert d.get("/api/v1/envoi-regles/ACME").status_code == 404
    for c in (adm, login(papp, db, "client_acme")):
        assert c.get("/api/v1/envoi-regles/ACME").status_code == 403
        assert c.post(f"/api/v1/envoi-regles/ACME/{v['id']}/annuler").status_code == 403
    assert db.scalars(select(Reglage)).first() is not None


def test_retour_arriere_quand_le_connecteur_n_est_plus_configure(papp, db, world, alert, wapi):
    """Adresse de l'API retirée ou devenue invalide après un envoi : 409 avec ce qu'il faut corriger, pas une erreur
    interne ; l'envoi reste dans son état, sans verrou, et le retour arrière repasse une fois le réglage rétabli."""
    _, m, adm = _pret(papp, db, world, alert, wapi)
    v = m.post("/api/v1/envoi-regles/ACME").json()
    assert v["statut"] == "depose"
    db.rollback()
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    bonne, t.wazuh_api_url = t.wazuh_api_url, "http://manager.invalide:55000"      # adresse devenue invalide
    db.commit()
    for action in ("annuler", "recharger"):
        r = m.post(f"/api/v1/envoi-regles/ACME/{v['id']}/{action}")
        assert r.status_code == 409 and "Adresse de l'API du manager Wazuh refusée" in r.json()["detail"], r.text
    db.rollback()
    db.get(Tenant, t.id).wazuh_api_url = bonne
    db.commit()
    # L'Admin efface l'adresse : le compte d'écriture part avec elle.
    assert adm.patch("/api/v1/admin/clients/ACME", json={"wazuh_api_url": ""}).status_code == 200
    r = m.post(f"/api/v1/envoi-regles/ACME/{v['id']}/annuler")
    assert r.status_code == 409 and "non configurée" in r.json()["detail"], r.text
    assert m.post(f"/api/v1/envoi-regles/ACME/{v['id']}/recharger").status_code == 409
    db.rollback()
    e = db.get(EnvoiRegles, v["id"])
    assert e.statut == "depose" and e.verrou is None
    _configurer(adm, wapi)
    r = m.post(f"/api/v1/envoi-regles/ACME/{v['id']}/annuler")
    assert r.status_code == 200 and r.json()["statut"] == "annule", r.text
