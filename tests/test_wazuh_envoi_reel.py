"""Envoi des règles contre un vrai manager Wazuh 4.x (ADR-0040, lot 8), facultatif : ignoré sans
KERYX_TEST_WAZUH_API (adresse de l'API, par exemple https://127.0.0.1:55000), KERYX_TEST_WAZUH_API_USER et
KERYX_TEST_WAZUH_API_PASSWORD. Conteneur jetable `wazuh/wazuh-manager:4.14.10` : certificat auto-signé, non vérifié ici.

Rejoue le code de Keryx (keryx/wazuh_regles.py) : lecture d'un fichier absent, dépôt d'une règle fille générée, rejeu par
logtest avant rechargement (alerte visée et alerte d'un autre agent), rechargement, remise de l'état d'origine."""
import os

import pytest

from keryx import wazuh_agents as wa
from keryx import wazuh_context as wz
from keryx import wazuh_regles as wr
from keryx import wazuh_xml
from keryx.wazuh_regles import evenement, verdict

URL = os.environ.get("KERYX_TEST_WAZUH_API")
pytestmark = pytest.mark.skipif(not URL, reason="KERYX_TEST_WAZUH_API non défini (manager Wazuh réel)")

LOG = "Dec 22 10:00:00 {h} sshd[123]: Failed password for invalid user admin from 10.0.0.5 port 22 ssh2"


class R:
    """Réglage minimal pour le générateur : exception sur la règle 5710 (utilisateur inexistant) pour web01."""
    ref, type, rule_id, numero_wazuh = "ESSAI-R1", "exception", "5710", 119990
    definition = {"agents": ["web01"]}


def _alerte(hote: str) -> dict:
    return {"full_log": LOG.format(h=hote), "location": "/var/log/auth.log", "decoder": {"name": "sshd"},
            "agent": {"id": "010", "name": hote, "ip": "10.0.0.9"}}


def test_depot_rejeu_rechargement_et_remise():
    cfg = wa.ApiConfig(endpoint=wz.parse_indexer_url(URL, True), username=os.environ["KERYX_TEST_WAZUH_API_USER"],
                       password=os.environ["KERYX_TEST_WAZUH_API_PASSWORD"], tls_verify=False, allow_loopback=True)
    regle = wazuh_xml.regle(R, numero=R.numero_wazuh, partage=None, agents_client=set())
    contenu, _ = wazuh_xml.fichier("ESSAI", [(R.ref, regle)])
    nom = wazuh_xml.nom_fichier("ESSAI")
    s = wr.Session(cfg)
    try:
        assert wazuh_xml.version_majeure(wr.version(s)) == 4
        avant = wr.lire(s, nom)
        wr.deposer(s, nom, contenu)
        assert wr.lire(s, nom) == contenu
        vise = wr.rejouer(s, *evenement(_alerte("web01")))
        autre = wr.rejouer(s, *evenement(_alerte("web02")))
        assert vise["regle"] == str(R.numero_wazuh) and vise["niveau"] == 0 and not vise["alerte"]
        assert autre["regle"] == "5710" and autre["alerte"]
        assert verdict(True, R.numero_wazuh, "5710", vise) == "ok" and verdict(False, R.numero_wazuh, "5710", autre) == "ok"
        assert wr.avertissements(wr.recharger(s)) == []
        with pytest.raises(wa.ApiError):
            wr.deposer(s, nom, "<group name=\"x\"><rule id=\"119991\"")         # XML mal formé : refusé au dépôt
        assert wr.lire(s, nom) == contenu
        wr.remettre(s, nom, avant)
        assert wr.lire(s, nom) == avant
        wr.recharger(s)
        with pytest.raises(wr.Refus):
            wr.lire(s, "local_rules.xml")                                           # Keryx ne lit que son fichier
    finally:
        s.close()
