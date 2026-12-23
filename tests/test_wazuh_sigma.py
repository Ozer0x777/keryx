"""Générateur des règles Wazuh 5 (ADR-0040, complément du 23/12/2026 ; PDIS IV.2.1.i, m, n, IV.3.8.g) : la règle de
l'indexeur est modifiée à partir de valeurs typées, jamais de texte libre ; la règle d'origine se retrouve à partir de
la règle en place ; sur un indexeur partagé, l'exception est limitée au client. Les formes attendues ont été relevées
sur un indexeur Wazuh 5.0.0 (keryx/wazuh_sigma.py) ; l'évaluation est celle du faux indexeur des tests."""
import copy
import hashlib
import json
from types import SimpleNamespace

from keryx import wazuh_sigma as ws

from .fake_wazuh5 import detecte, evenement, regle_ssh

ID = "e63e191b-0f58-4770-8d8b-9ede89eda4e4"


def R(n, type="exception", **definition):
    return SimpleNamespace(ref=f"ACME-R{n}", type=type, definition=definition, rule_id=ID)


def _lue(doc=None, espaces=("draft", "test", "custom")):
    doc = doc or regle_ssh(ID)
    return {"id": ID, "espaces": {e: copy.deepcopy(doc) for e in espaces}}


def _gen(items, lue=None, partage=False, groupe=None, agents=frozenset(), **kw):
    return ws.regle(ID, lue if lue is not None else _lue(), items, cle="ACME", partage=partage, groupe=groupe,
                    agents_client=set(agents), **kw)


def _en_place(res):
    """La règle telle que l'indexeur la rendrait après l'écriture : identifiant et dates en plus."""
    return {**copy.deepcopy(res.resource), "id": ID,
            "metadata": {**res.resource["metadata"], "date": "2026-12-01", "modified": "2026-12-23"}}


def test_exception_sur_un_indexeur_dedie():
    res = _gen([R(3, agents=["srv-002", "srv-001"], ips=["10.0.0.0/8"], champs=[{"nom": "user.name", "valeur": "root"}])])
    assert [x for x, _ in res.inclus] == ["ACME-R3"] and not res.exclus and not res.retrait and not res.a_jour
    det = res.resource["detection"]
    assert det["keryx_ACME_R3"] == {"wazuh.agent.name": ["srv-001", "srv-002"], "source.ip|cidr": ["10.0.0.0/8"],
                                    "user.name": "root"}
    assert det["condition"] == "(1 of selection_*) and not keryx_ACME_R3"
    assert res.resource["metadata"]["references"][-1] == "Keryx ACME-R3 : exception"
    assert "id" not in res.resource and "date" not in res.resource["metadata"]      # tenus par l'indexeur
    assert res.titre.startswith("SSH root login") and res.id == ID
    # Seul l'événement qui remplit toutes les conditions est écarté.
    assert not detecte(res.resource, evenement("srv-002", "10.1.2.3"))
    assert detecte(res.resource, evenement("srv-003", "10.1.2.3")) and detecte(res.resource, evenement("srv-002", "203.0.113.7"))
    # Génération stable, et reconnue « à jour » une fois en service.
    assert _gen([R(3, agents=["srv-001", "srv-002"], ips=["10.0.0.0/8"], champs=[{"nom": "user.name", "valeur": "root"}])]
                ).resource == res.resource
    assert _gen([R(3, agents=["srv-002", "srv-001"], ips=["10.0.0.0/8"], champs=[{"nom": "user.name", "valeur": "root"}])],
                _lue(_en_place(res))).a_jour


def test_valeurs_comparees_exactement():
    res = _gen([R(1, champs=[{"nom": "process.command_line", "valeur": "rm -rf C:\\tmp\\*.log ?"},
                             {"nom": "destination.ip", "valeur": "192.0.2.10"}, {"nom": "source.port", "valeur": "22"}])])
    sel = res.resource["detection"]["keryx_ACME_R1"]
    assert sel == {"process.command_line": "rm -rf C:\\\\tmp\\\\\\*.log \\?", "destination.ip|cidr": "192.0.2.10/32",
                   "source.port": "22"}
    ev = evenement(process__command_line="rm -rf C:\\tmp\\*.log ?", destination__ip="192.0.2.10", source__port=22)
    assert not detecte(res.resource, ev)
    # Sans l'échappement, « * » et « ? » seraient des jokers : cet événement serait écarté à tort.
    assert detecte(res.resource, evenement(process__command_line="rm -rf C:\\tmp\\tout.log x",
                                           destination__ip="192.0.2.10", source__port=22))
    assert any("exactement" in a["texte"] for a in res.inclus[0][1])


def test_indexeur_partage_limite_au_client():
    res = _gen([R(1, ips=["10.0.0.0/24"])], partage=True, groupe="acme")
    assert res.resource["detection"]["keryx_ACME_R1"] == {"wazuh.agent.groups": "acme", "source.ip|cidr": ["10.0.0.0/24"]}
    assert not detecte(res.resource, evenement("srv-001", "10.0.0.9", groupes=("default", "acme")))
    assert detecte(res.resource, evenement("srv-001", "10.0.0.9", groupes=("autre",)))
    # Sans groupe : les agents connus du client ; aucun agent connu, ou un agent inconnu : pas de règle.
    res = _gen([R(1, ips=["10.0.0.0/24"])], partage=True, agents={"srv-002", "srv-001"})
    assert res.resource["detection"]["keryx_ACME_R1"]["wazuh.agent.name"] == ["srv-001", "srv-002"]
    assert "aucun agent connu" in _gen([R(1, ips=["10.0.0.0/24"])], partage=True).exclus[0][1]["texte"]
    assert "agents inconnus" in _gen([R(1, agents=["poste-autre"])], partage=True, agents={"srv-001"}).exclus[0][1]["texte"]
    # Niveau et état de la règle : ils vaudraient pour tous les clients de l'indexeur.
    for r in (R(1, "niveau", niveau_cible="low"), R(2, "desactivation")):
        res = _gen([r], partage=True, groupe="acme")
        assert res.resource is None and "Indexeur partagé" in res.exclus[0][1]["texte"]


def test_regle_standard_inconnue_ou_d_une_autre_version():
    res = _gen([R(1, agents=["srv-001"])], _lue(espaces=("standard",)))
    assert res.resource is None and "espace Standard" in res.exclus[0][1]["texte"]
    assert "introuvable" in _gen([R(1, agents=["srv-001"])], {}).exclus[0][1]["texte"]
    assert "en préparation" in _gen([R(1, agents=["srv-001"])], _lue(espaces=("draft",))).exclus[0][1]["texte"]
    res = ws.regle("5710", None, [R(1, agents=["srv-001"])], cle="ACME", partage=False, groupe=None, agents_client=set())
    assert "UUID" in res.exclus[0][1]["texte"]


def test_niveau_desactivation_et_retour_a_l_origine():
    res = _gen([R(4, "niveau", niveau_cible="high"), R(5, "desactivation")])
    assert res.resource["level"] == "high" and res.resource["enabled"] is False
    assert res.resource["metadata"]["references"][-2:] == ["Keryx ACME-R4 : niveau, origine medium",
                                                         "Keryx ACME-R5 : desactivation"]
    assert res.resource["detection"] == regle_ssh(ID)["detection"]
    en_place = _lue(_en_place(res))
    # Régénérée à partir de la règle en service : identique ; réglage retiré : le niveau d'origine revient.
    assert _gen([R(4, "niveau", niveau_cible="high"), R(5, "desactivation")], en_place).a_jour
    seul = _gen([R(5, "desactivation")], en_place)
    assert seul.resource["level"] == "medium" and seul.resource["enabled"] is False
    retrait = _gen([], en_place)
    origine = ws._propre(regle_ssh(ID))
    assert retrait.retrait and retrait.resource == origine
    assert _gen([], _lue()).resource is None                              # rien à écrire, rien à retirer
    # Cas que Keryx ne génère pas.
    textes = [m["texte"] for _, m in _gen([R(1, "niveau", niveau_cible="high", agents=["srv-001"]),
                                           R(2, "niveau", niveau_cible="medium"), R(3, "niveau", niveau_cible="low"),
                                           R(4, "niveau", niveau_cible="high"), R(5, "nouvelle_regle", description="x"),
                                           R(6, "exception")]).exclus]
    assert "seconde règle" in textes[0] and "déjà au niveau medium" in textes[1] and "ACME-R3 change déjà" in textes[2]
    assert "à la main" in textes[3] and "au moins un agent" in textes[4]


def test_plusieurs_reglages_et_autres_clients():
    res = _gen([R(3, agents=["srv-001"]), R(12, ips=["10.0.0.0/8"])])
    assert res.resource["detection"]["condition"] == "(1 of selection_*) and not keryx_ACME_R3 and not keryx_ACME_R12"
    # Un autre client du même indexeur a déjà son exception : elle reste en place, la nôtre s'ajoute.
    autre = ws.regle(ID, _lue(), [SimpleNamespace(ref="DELTA-R2", type="exception", definition={"agents": ["d-01"]})],
                     cle="DELTA", partage=True, groupe="delta", agents_client={"d-01"})
    lue = _lue(_en_place(autre))
    res = _gen([R(3, agents=["srv-001"])], lue, partage=True, groupe="acme", agents={"srv-001"}, cles_visibles={"ACME", "DELTA"})
    det = res.resource["detection"]
    assert det["condition"] == "(1 of selection_*) and not keryx_ACME_R3 and not keryx_DELTA_R2"      # ordre stable
    assert det["keryx_DELTA_R2"] == {"wazuh.agent.groups": "delta", "wazuh.agent.name": ["d-01"]}
    assert res.resource["metadata"]["references"][-2:] == ["Keryx DELTA-R2 : exception", "Keryx ACME-R3 : exception"]
    # Retrait du nôtre : la règle retrouve l'état laissé par l'autre client.
    assert _gen([], _lue(_en_place(res)), cles_visibles={"ACME", "DELTA"}).resource == autre.resource
    # [PDIS IV.3.8.g] Une équipe qui ne suit pas l'autre client ne voit pas ses conditions.
    cloisonne = _gen([R(3, agents=["srv-001"])], lue, partage=True, groupe="acme", agents={"srv-001"}, cles_visibles={"ACME"})
    assert cloisonne.resource is None and "autre client" in cloisonne.exclus[0][1]["texte"]
    assert "d-01" not in json.dumps(cloisonne.exclus)


def test_refus_du_generateur():
    def texte(lue=None, **definition):
        return _gen([R(1, **definition)], lue).exclus[0][1]["texte"]

    assert "champ d'alerte Wazuh 4.x" in texte(champs=[{"nom": "data.srcuser", "valeur": "root"}])
    assert "interrogeable" in texte(champs=[{"nom": "event.original", "valeur": "x"}])
    assert "liste des agents" in texte(champs=[{"nom": "wazuh.agent.name", "valeur": "srv-001"}])
    assert "Wazuh Common Schema attendu" in texte(champs=[{"nom": "user..name", "valeur": "x"}])
    assert "champ d'alerte Wazuh 4.x" in texte(champs=[{"nom": "full_log", "valeur": "x"}])
    assert _gen([R(1, champs=[{"nom": "message", "valeur": "x"}])]).resource["detection"]["keryx_ACME_R1"] == {"message": "x"}
    doc = regle_ssh(ID)
    doc["level"] = "5"
    assert "n'est pas un niveau connu" in _gen([R(1, "niveau", niveau_cible="low")], _lue(doc)).exclus[0][1]["texte"]
    assert "adresse ou réseau IP" in texte(champs=[{"nom": "source.ip", "valeur": "pas-une-ip"}])
    assert "en garder une seule" in texte(champs=[{"nom": "user.name", "valeur": "a"}, {"nom": "user.name", "valeur": "b"}])
    doc = regle_ssh(ID)
    doc["detection"]["condition"] = "1 of them"
    assert "engloberait" in texte(_lue(doc), agents=["srv-001"])
    # Règle retouchée à la main dans Wazuh : une sélection de Keryx que la condition n'emploie pas.
    doc = regle_ssh(ID)
    doc["detection"]["keryx_ACME_R9"] = {"user.name": "x"}
    assert "modifiée à la main" in texte(_lue(doc), agents=["srv-001"])


def test_fichier_du_client():
    res = _gen([R(3, agents=["srv-001"])])
    contenu, sha = ws.fichier("ACME", [res, _gen([R(4, "exception")])])
    assert sha == hashlib.sha256(contenu.encode()).hexdigest() and ws.nom_fichier("ACME") == "keryx_ACME_wazuh5.json"
    doc = json.loads(contenu)
    assert doc["reglages"] == ["ACME-R3"] and len(doc["regles"]) == 1 and len(doc["consignes"]) == 4
    r = doc["regles"][0]
    assert r["requete"] == {"methode": "PUT", "chemin": f"/_plugins/_content_manager/rules/{ID}",
                            "corps": {"resource": res.resource}}
    assert ws.fichier("ACME", [res])[1] == sha                              # même contenu, même empreinte
    assert ws.fichier("ACME", []) == ("", hashlib.sha256(b"").hexdigest())


def test_evenement_vise():
    ev = evenement("srv-002", "10.1.2.3", source__port=22)
    assert ws.vise({"agents": ["srv-002"], "ips": ["10.0.0.0/8"], "champs": [{"nom": "source.port", "valeur": "22"}]}, ev)
    assert not ws.vise({"agents": ["srv-001"]}, ev) and not ws.vise({"ips": ["192.168.0.0/16"]}, ev)
    assert not ws.vise({"champs": [{"nom": "user.name", "valeur": "Root"}]}, ev)      # casse différente
    assert ws.vise({"champs": [{"nom": "source.ip", "valeur": "10.1.2.0/24"}]}, ev) and not ws.vise({}, ev)
