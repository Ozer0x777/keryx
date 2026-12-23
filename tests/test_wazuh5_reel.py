"""Réglages des règles contre un vrai indexeur Wazuh 5 (ADR-0040, complément du 23/12/2026), facultatif : ignoré sans
KERYX_TEST_WAZUH5 (adresse de l'indexeur, par exemple https://localhost:19200). Conteneur jetable
`wazuh/wazuh-indexer:5.0.0`. Variables : KERYX_TEST_WAZUH5_CA (fichier de l'autorité ; sans lui, le certificat n'est pas
vérifié), KERYX_TEST_WAZUH5_ADMIN, _LECTURE et _ECRITURE (« identifiant:mot de passe » : l'administrateur remet la règle
d'essai dans son état de départ, les deux autres sont les comptes restreints de docs/regles-wazuh5.md),
KERYX_TEST_WAZUH5_REGLE (identifiant Content Manager d'une règle personnalisée d'essai, présente dans les espaces Draft,
Test et Custom, dans une intégration dont le titre est « keryx-essai »), KERYX_TEST_WAZUH5_REGLE_ALERTES (identifiant
de sa copie Security Analytics) et KERYX_TEST_WAZUH5_REGLE_STANDARD (une règle fournie par Wazuh), facultatifs.

Rejoue le code de Keryx (keryx/wazuh_sigma.py, keryx/wazuh_regles5.py) : lecture, génération, écriture en espace Draft,
promotion en espace Test, essai avant et après, mise en service, règle reconnue à jour, changement de niveau, retour."""
import os
from types import SimpleNamespace

import pytest

from keryx import wazuh_agents as wa
from keryx import wazuh_context as wz
from keryx import wazuh_regles5 as w5
from keryx import wazuh_sigma as ws

from .fake_wazuh5 import evenement, regle_ssh

URL = os.environ.get("KERYX_TEST_WAZUH5")
pytestmark = pytest.mark.skipif(not URL, reason="KERYX_TEST_WAZUH5 non défini (indexeur Wazuh 5 réel)")


def _session(compte: str, delai: float = 60.0) -> w5.Session:
    ident, _, secret = os.environ[f"KERYX_TEST_WAZUH5_{compte}"].partition(":")
    ca = os.environ.get("KERYX_TEST_WAZUH5_CA")
    cfg = wa.ApiConfig(endpoint=wz.parse_indexer_url(URL, True), username=ident, password=secret, tls_verify=bool(ca),
                       ca_pem=open(ca).read() if ca else None, allow_loopback=True)
    return w5.Session(cfg, delai, "d'écriture des règles" if compte != "LECTURE" else "de lecture")


def R(n, type="exception", **definition):
    return SimpleNamespace(ref=f"ESSAI-R{n}", type=type, definition=definition)


def test_circuit_complet_sur_un_vrai_indexeur():
    ident = os.environ["KERYX_TEST_WAZUH5_REGLE"]
    base = ws._propre(regle_ssh(ident))
    adm, lec, ecr = _session("ADMIN"), _session("LECTURE"), _session("ECRITURE", 120.0)
    try:
        w5.remettre(adm, {ident: base}, True)                              # état de départ dans les trois espaces
        lue = w5.lire(lec, [ident])[ident]
        assert set(lue["espaces"]) == {"draft", "test", "custom"} and w5._meme(ws._propre(lue["espaces"]["custom"]), base)
        base = ws._propre(lue["espaces"]["custom"])                        # avec les valeurs par défaut de l'indexeur
        alertes = os.environ.get("KERYX_TEST_WAZUH5_REGLE_ALERTES")
        if alertes:
            assert w5.lire(lec, [alertes])[alertes]["id"] == ident          # identifiant vu dans les alertes
        with pytest.raises(wa.ApiError) as refus:
            w5._ecrire(lec, ident, base)                                    # le compte de lecture n'écrit pas
        assert refus.value.reason == "droits"

        def generer(items):
            return ws.regle(ident, w5.lire(lec, [ident])[ident], items, cle="ESSAI", partage=False, groupe=None,
                            agents_client=set())

        exception = R(1, agents=["srv-002"], ips=["10.0.0.0/8"], champs=[{"nom": "user.name", "valeur": "root"}])
        res = generer([exception])
        plan = {ident: res.resource}
        avant = w5.precedent(ecr, plan, {ident: res.actuelle})
        assert avant == {ident: base}
        w5.deposer(ecr, plan)
        integ = w5.integrations(ecr, [ident])[ident]
        vise, autre_agent, autre_ip = evenement("srv-002", "10.1.2.3"), evenement("srv-001", "10.1.2.3"), evenement("srv-002")
        for ev, attendu in ((vise, True), (autre_agent, False), (autre_ip, False)):
            en_service, a_l_essai = w5.tester(ecr, "custom", integ, ev, ident), w5.tester(ecr, "test", integ, ev, ident)
            assert en_service["detecte"] and a_l_essai["detecte"] != attendu
            assert w5.verdict("exception", attendu, None, en_service, a_l_essai) == "ok"
        with pytest.raises(w5.Refus):                                       # un envoi est déjà en espace Test
            w5.precedent(ecr, plan, {ident: res.actuelle})
        w5.mettre_en_service(ecr, plan)
        assert generer([exception]).a_jour                                  # même règle une fois en service
        assert not w5.tester(ecr, "custom", integ, vise, ident)["detecte"]
        # Changement de niveau en plus, puis retrait de tout : la règle d'origine revient.
        res2 = generer([exception, R(2, "niveau", niveau_cible="high")])
        assert res2.resource["level"] == "high" and not res2.a_jour
        w5.precedent(ecr, {ident: res2.resource}, {ident: res2.actuelle})
        w5.deposer(ecr, {ident: res2.resource})
        assert w5.tester(ecr, "test", integ, autre_agent, ident) == {"detecte": True, "niveau": "high"}
        assert w5.tester(ecr, "custom", integ, autre_agent, ident)["niveau"] == "medium"
        w5.mettre_en_service(ecr, {ident: res2.resource})
        retrait = generer([])
        assert retrait.retrait and retrait.resource == base
        w5.remettre(ecr, avant, True)
        assert ws._propre(w5.lire(lec, [ident])[ident]["espaces"]["custom"]) == base
        # Un champ hors du Wazuh Common Schema est refusé par l'indexeur, sans rien écrire.
        hors = {**base, "detection": {**base["detection"], "keryx_ESSAI_R9": {"data.srcuser": "root"},
                                      "condition": "(1 of selection_*) and not keryx_ESSAI_R9"}}
        with pytest.raises(wa.ApiError) as refus:
            w5._ecrire(ecr, ident, hors)
        assert "Wazuh Common Schema" in refus.value.message
        standard = os.environ.get("KERYX_TEST_WAZUH5_REGLE_STANDARD")
        if standard:
            lue = w5.lire(lec, [standard])[standard]
            assert set(lue["espaces"]) == {"standard"}
            res = ws.regle(standard, lue, [R(3, agents=["srv-002"])], cle="ESSAI", partage=False, groupe=None, agents_client=set())
            assert res.resource is None and "espace Standard" in res.exclus[0][1]["texte"]
            with pytest.raises(wa.ApiError) as refus:                       # Wazuh 5.0.0 : une règle standard ne se modifie pas
                w5._ecrire(adm, standard, ws._propre(lue["espaces"]["standard"]))
            assert "not in draft space" in refus.value.message
    finally:
        for s in (adm, lec, ecr):
            s.close()
