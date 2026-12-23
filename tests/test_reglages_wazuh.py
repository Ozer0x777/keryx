"""Règle Wazuh 4.x générée à partir des réglages (ADR-0040, lot 5 ; PDIS IV.2.1.i, m, n ; IV.3.8.g) : générateur
(valeurs échappées, jamais de texte libre), numéro attribué à la validation, fichier du client et son empreinte,
manager partagé par défaut, cloisonnement, Wazuh 5. Le comportement dans Wazuh a été vérifié sur un manager 4.14.10
(voir l'ADR-0040, « Essais »)."""
import hashlib
import re
import xml.etree.ElementTree as ET
from types import SimpleNamespace as N

import pytest
from sqlalchemy import select

from keryx import reglages, wazuh_xml
from keryx.models import AuditEntry, Reglage, Tenant

from .conftest import login
from .test_reglages import REGLE, _creer, _statut, _tickets


def _r(type_="exception", definition=None, rid="5712", ref="ACME-R1"):
    return N(ref=ref, type=type_, rule_id=rid, definition=definition or {})


def _gen(r, partage=False, agents=(), numero=110000, **kw):
    return wazuh_xml.regle(r, numero=numero, partage=partage, agents_client=set(agents), **kw)


def _valeurs(e):
    return [v for x in e.iter() for v in [x.text or "", *x.attrib.values()]]


# ---------------------------------------------------------------- générateur
def test_echappement_octet_par_octet():
    assert wazuh_xml.octets("srv-01") == "srv\\x2d01"
    assert wazuh_xml.exacte("Jé <b>&'\"") == "^J\\xc3\\xa9\\x20\\x3cb\\x3e\\x26\\x27\\x22$"
    assert wazuh_xml.motif_agents(["web01", "db-1"]) == "^\\((?:db\\x2d1|web01)\\) "
    assert wazuh_xml.version_majeure("v4.14.10") == 4 and wazuh_xml.version_majeure("5.0.0") == 5
    assert wazuh_xml.version_majeure(None) is None


def test_exception_conditions_typees():
    g = _gen(_r(definition={"agents": ["srv-001"], "ips": ["10.0.0.0/24"],
                            "champs": [{"nom": "data.win.eventdata.targetUserName", "valeur": "svc <b>&é"},
                                       {"nom": "data.dstuser", "valeur": "root"}, {"nom": "data.url", "valeur": "/a?b=c"}]}))
    e = g.element
    assert e.get("id") == "110000" and e.get("level") == "0" and e.findtext("if_sid") == "5712"
    assert e.find("location").get("type") == "pcre2" and e.findtext("location") == "^\\((?:srv\\x2d001)\\) "
    assert e.findtext("srcip") == "10.0.0.0/24"
    f = e.find("field")
    assert f.get("name") == "win.eventdata.targetUserName" and f.get("type") == "pcre2"
    assert f.text == "^svc\\x20\\x3cb\\x3e\\x26\\xc3\\xa9$"
    assert e.findtext("user") == "^root$" and e.findtext("url") == "^\\x2fa\\x3fb\\x3dc$"
    assert e.findtext("group") == "keryx_exception," and "exception à la règle 5712" in e.findtext("description")
    # Aucun caractère que Wazuh lirait mal : il ne décode pas les entités XML.
    assert not any(c in v for v in _valeurs(e) for c in "<>&\"'")
    assert any("corrélations" in a["texte"] for a in g.avertissements)
    assert any("dstuser" in a["texte"] for a in g.avertissements)
    a = next(a for a in g.avertissements if "dstuser" in a["texte"])
    assert a["modele"].startswith("« {champ} »") and a["params"] == {"champ": "data.dstuser"}   # traduit par l'interface
    ET.fromstring(g.xml())


def test_niveau_desactivation_et_refus():
    g = _gen(_r("niveau", {"niveau_cible": "high"}), description="sshd: brute force <x>", groupes=["sshd", "bad group!"])
    assert g.niveau == 10 and g.element.get("level") == "10"
    assert "(sshd" not in g.element.findtext("description")           # description d'origine non sûre : omise
    assert g.element.findtext("group") == "sshd,keryx_niveau,"
    assert any("110000" in a["texte"] and "Moyenne" in a["texte"] for a in g.avertissements)
    g = _gen(_r("niveau", {"niveau_cible": "critical"}), description="sshd: brute force")
    assert g.niveau == 14 and "(sshd: brute force)" in g.element.findtext("description")
    assert _gen(_r("desactivation")).element.get("level") == "0"
    refus = [
        (_r("desactivation"), {"partage": True}, "partagé"),
        (_r("nouvelle_regle", {"description": "x"}, rid=None), {}, "à la main"),
        (_r(rid="abc-uuid"), {}, "identifiant"),
        (_r(definition={}), {}, "au moins un agent"),
        (_r(definition={"champs": [{"nom": "agent.name", "valeur": "x"}]}), {}, "data."),
        (_r(definition={"champs": [{"nom": "data.srcuser", "valeur": "a"}, {"nom": "data.dstuser", "valeur": "b"}]}), {}, "<user>"),
        (_r(definition={"ips": ["10.0.0.1"], "champs": [{"nom": "data.srcip", "valeur": "10.0.0.2"}]}), {}, "<srcip>"),
        (_r(definition={"champs": [{"nom": "data.dstip", "valeur": "pas une ip"}]}), {}, "adresse"),
        (_r(definition={"agents": ["srv-999"]}), {"partage": True, "agents": ["srv-001"]}, "inconnus"),
        (_r(definition={"ips": ["10.0.0.1"]}), {"partage": True}, "aucun agent connu"),
        (_r(definition={"ips": ["10.0.0.1"]}), {"numero": 5712}, "plage"),
    ]
    for r, kw, attendu in refus:
        with pytest.raises(wazuh_xml.NonGenerable, match=attendu):
            _gen(r, **kw)


def test_manager_partage_limite_aux_agents_du_client():
    g = _gen(_r(definition={"ips": ["10.0.0.1"]}), partage=True, agents=["srv-002", "srv-001"])
    assert g.element.findtext("location") == "^\\((?:srv\\x2d001|srv\\x2d002)\\) "
    assert any("limitée aux agents connus" in a["texte"] for a in g.avertissements)
    trop = [f"a{i}" for i in range(wazuh_xml.AGENTS_MAX + 1)]
    with pytest.raises(wazuh_xml.NonGenerable, match="préciser"):
        _gen(_r(definition={"ips": ["10.0.0.1"]}), partage=True, agents=trop)


def test_fichier_ordre_empreinte_et_vide():
    niveau = _gen(_r("niveau", {"niveau_cible": "low"}, ref="ACME-R1"), numero=110000)
    exc = _gen(_r(definition={"agents": ["a"]}, ref="ACME-R2"), numero=110005)
    contenu, sha = wazuh_xml.fichier("ACME", [("ACME-R1", niveau), ("ACME-R2", exc)])
    assert sha == hashlib.sha256(contenu.encode()).hexdigest()
    racine = ET.fromstring(contenu)
    assert racine.get("name") == "keryx,keryx_ACME,"
    assert [x.get("id") for x in racine.iter("rule")] == ["110005", "110000"]   # l'exception d'abord
    assert not any("--" in c for c in re.findall(r"<!--(.*?)-->", contenu, re.S))
    assert "Réglages : ACME-R2, ACME-R1." in contenu
    assert wazuh_xml.fichier("ACME", [("ACME-R2", exc), ("ACME-R1", niveau)]) == (contenu, sha)   # stable
    assert wazuh_xml.fichier("ACME", []) == ("", hashlib.sha256(b"").hexdigest())


# ---------------------------------------------------------------- API
def _valider(a, m, ref="ACME-R1"):
    assert _statut(a, ref, "propose").status_code == 200
    r = _statut(m, ref, "valide")
    assert r.status_code == 200, r.text
    return r.json()


def test_regle_du_reglage_numero_et_fichier(app, db, world, alert):
    _tickets(app, world, alert, n=2)
    _tickets(app, world, alert, client="DELTA", n=1)
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    definition = {"agents": ["srv-001"], "champs": [{"nom": "data.srcuser", "valeur": "svc <b>"}]}
    assert _creer(a, definition=definition).status_code == 201
    p = a.get("/api/v1/reglages/ACME-R1/wazuh").json()
    assert p["disponible"] and p["generable"] and p["provisoire"] and p["numero"] == 110000
    assert p["fichier"] == "keryx_ACME.xml" and not p["dans_fichier"] and p["partage"]
    e = ET.fromstring(p["xml"])
    assert e.findtext("if_sid") == REGLE and e.findtext("user") == "^svc\\x20\\x3cb\\x3e$"
    v = _valider(a, m)
    assert v["numero_wazuh"] == 110000 and v["historique"][-1]["details"]["numero_wazuh"] == 110000
    # Numéros uniques pour tout Keryx : un même manager peut servir plusieurs clients.
    d = login(app, db, "analyst_delta")
    assert _creer(d, client="DELTA", definition={"agents": ["srv-101"]}).status_code == 201
    assert _valider(d, m, "DELTA-R1")["numero_wazuh"] == 110001
    f = a.get("/api/v1/fichier-regles/ACME").json()
    assert [x["ref"] for x in f["inclus"]] == ["ACME-R1"] and f["exclus"] == []
    assert f["sha256"] == hashlib.sha256(f["contenu"].encode()).hexdigest()
    assert f["version_suggeree"] == f"keryx_ACME.xml {f['sha256'][:12]}"
    assert [x.get("id") for x in ET.fromstring(f["contenu"]).iter("rule")] == ["110000"]
    t = a.get("/api/v1/fichier-regles/ACME/telecharger")
    assert t.status_code == 200 and t.text == f["contenu"] and t.headers["x-keryx-sha256"] == f["sha256"]
    assert 'filename="keryx_ACME.xml"' in t.headers["content-disposition"]
    db.rollback()
    e = db.scalars(select(AuditEntry).where(AuditEntry.action == "reglage.export_wazuh")).one()
    assert e.object_id == "ACME" and e.details["sha256"] == f["sha256"] and e.details["reglages"] == ["ACME-R1"]
    # Déployé : toujours dans le fichier ; abandonné : retiré, numéro jamais réutilisé.
    assert _statut(a, "ACME-R1", "deploye", version_regles=f["version_suggeree"]).status_code == 200
    assert [x["ref"] for x in a.get("/api/v1/fichier-regles/ACME").json()["inclus"]] == ["ACME-R1"]
    assert _statut(m, "ACME-R1", "valide", motif="Retiré de Wazuh après essai.").status_code == 200
    assert _statut(m, "ACME-R1", "abandonne", motif="Remplacé par un autre réglage.").status_code == 200
    vide = a.get("/api/v1/fichier-regles/ACME").json()
    assert vide["inclus"] == [] and vide["contenu"] == ""
    assert _creer(a, definition={"agents": ["srv-002"]}).json()["ref"] == "ACME-R2"
    assert _valider(a, m, "ACME-R2")["numero_wazuh"] == 110002


def test_cloisonnement_et_roles(app, db, world, alert):
    _tickets(app, world, alert, n=1)
    a = login(app, db, "analyst_acme")
    _creer(a)
    for chemin in ("/api/v1/fichier-regles/DELTA", "/api/v1/fichier-regles/DELTA/telecharger"):
        assert a.get(chemin).status_code == 404
    assert login(app, db, "analyst_delta").get("/api/v1/reglages/ACME-R1/wazuh").status_code == 404
    for u in ("admin", "client_acme"):
        c = login(app, db, u)
        for chemin in ("/api/v1/reglages/ACME-R1/wazuh", "/api/v1/fichier-regles/ACME",
                       "/api/v1/fichier-regles/ACME/telecharger"):
            assert c.get(chemin).status_code == 403


def test_manager_partage_par_defaut_puis_dedie(app, db, world, alert):
    _tickets(app, world, alert, n=2)
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    _creer(a, definition={"ips": ["10.0.0.0/24"]})                     # ACME-R1 : sans agent
    _creer(a, type="desactivation", definition={})                    # ACME-R2
    _creer(a, definition={"agents": ["poste-autre-client"]})          # ACME-R3 : agent inconnu du client
    for ref in ("ACME-R1", "ACME-R2", "ACME-R3"):
        _valider(a, m, ref)
    f = a.get("/api/v1/fichier-regles/ACME").json()
    assert f["partage"] and not f["dedie_declare"]
    assert [x["ref"] for x in f["inclus"]] == ["ACME-R1"]
    assert {x["ref"]: x["raison"].split(" :")[0] for x in f["exclus"]} == {
        "ACME-R2": "Manager partagé entre plusieurs clients", "ACME-R3": "Manager partagé"}
    loc = ET.fromstring(f["contenu"]).find(".//location").text
    assert loc == "^\\((?:srv\\x2d001|srv\\x2d002)\\) "                 # agents connus du client seulement
    assert a.put("/api/v1/politique/ACME", json={"wazuh_manager_dedie": True}).status_code == 403
    r = m.put("/api/v1/politique/ACME", json={"wazuh_manager_dedie": True}).json()
    assert r["wazuh_manager_dedie"] and r["wazuh_manager_partage"] is None
    f = a.get("/api/v1/fichier-regles/ACME").json()
    assert f["partage"] is None and [x["ref"] for x in f["inclus"]] == ["ACME-R1", "ACME-R2", "ACME-R3"]
    assert ET.fromstring(f["contenu"]).find(".//rule[@id='110000']/location") is None
    db.rollback()
    assert "wazuh_manager_dedie" in db.scalars(select(AuditEntry.details).where(
        AuditEntry.action == "client.politique")).all()[-1]
    # Déclaré dédié, mais Keryx sait que le manager sert un autre client : tenu pour partagé.
    acme, delta = (db.get(Tenant, world["tenants"][k].id) for k in ("ACME", "DELTA"))
    acme.wazuh_api_url = delta.wazuh_api_url = "https://wazuh.example:55000"
    db.commit()
    assert "même API" in a.get("/api/v1/fichier-regles/ACME").json()["partage"]
    delta.wazuh_api_url, acme.wazuh_api_group = None, "acme"
    db.commit()
    assert "groupe d'agents" in a.get("/api/v1/fichier-regles/ACME").json()["partage"]


def test_wazuh5_et_nouvelle_regle(app, db, world, alert):
    _tickets(app, world, alert, n=1)
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    _creer(a, type="nouvelle_regle", rule_id=None, definition={"description": "Connexion hors horaires"})
    p = a.get("/api/v1/reglages/ACME-R1/wazuh").json()
    assert p["disponible"] and not p["generable"] and "à la main" in p["raison"] and p["numero"] is None
    assert _valider(a, m)["numero_wazuh"] is None                    # pas de règle générée, pas de numéro
    assert a.get("/api/v1/fichier-regles/ACME").json()["exclus"][0]["ref"] == "ACME-R1"
    t = db.get(Tenant, world["tenants"]["ACME"].id)
    t.wazuh_manager_version = "v5.0.0"
    db.commit()
    # Client passé en Wazuh 5 : générateur Sigma (tests/test_reglages_wazuh5.py). Une règle 4.x n'y a plus de sens.
    _creer(a)
    p = a.get("/api/v1/reglages/ACME-R1/wazuh").json()
    assert p["format"] == "wazuh5_sigma" and p["disponible"] and not p["generable"] and "à la main" in p["raison"]
    p = a.get("/api/v1/reglages/ACME-R2/wazuh").json()
    assert not p["generable"] and "UUID" in p["raison"] and p["raison_i18n"]["params"] == {"regle": REGLE}
    r = a.get("/api/v1/fichier-regles/ACME/telecharger")
    assert r.status_code == 409 and "Aucune règle" in r.json()["detail"]


def test_numero_attribue_malgre_une_attribution_concurrente(app, db, world, alert, monkeypatch):
    _tickets(app, world, alert, n=1)
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    _creer(a)
    _creer(a, definition={"agents": ["srv-001"]})
    _valider(a, m, "ACME-R1")
    # Simule une validation concurrente : le premier numéro calculé vient d'être pris par ACME-R1.
    suite = iter([110000, 110001])
    monkeypatch.setattr(reglages, "numero_suivant", lambda db: next(suite))
    assert _valider(a, m, "ACME-R2")["numero_wazuh"] == 110001
    db.rollback()
    assert sorted(db.scalars(select(Reglage.numero_wazuh)).all()) == [110000, 110001]
