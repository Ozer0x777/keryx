"""Essai du générateur sur un vrai manager Wazuh 4.x (ADR-0040, lot 5, « Essais »). Facultatif : lancé seulement si
KERYX_TEST_WAZUH_CONTENEUR nomme un conteneur wazuh/wazuh-manager:4.14.x démarré, par exemple :

    docker run -d --name keryx-wazuh-essai wazuh/wazuh-manager:4.14.10
    KERYX_TEST_WAZUH_CONTENEUR=keryx-wazuh-essai pytest tests/test_wazuh_xml_reel.py

Le fichier généré est déposé dans etc/rules, contrôlé par wazuh-analysisd -t, puis des événements sont rejoués par
wazuh-logtest (socket du manager) : l'exception écarte le bon agent et le bon réseau, le changement de niveau s'applique,
l'exception l'emporte sur le changement de niveau, une valeur accentuée ou spéciale est comparée exactement."""
import json
import os
import subprocess
from types import SimpleNamespace as N

import pytest

from keryx import wazuh_xml

CONTENEUR = os.environ.get("KERYX_TEST_WAZUH_CONTENEUR")
pytestmark = pytest.mark.skipif(not CONTENEUR, reason="KERYX_TEST_WAZUH_CONTENEUR non défini")
SSHD = "Dec 22 07:00:00 {h} sshd[123]: Failed password for {u} from {ip} port 22 ssh2"
LOGTEST = """import socket,struct,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.connect('/var/ossec/queue/sockets/logtest')
m=sys.argv[1].encode();s.sendall(struct.pack('<I',len(m))+m)
n=struct.unpack('<I',s.recv(4))[0];d=b''
while len(d)<n: d+=s.recv(n-len(d))
print(d.decode())"""


def _exec(*args, entree: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "exec", "-i", CONTENEUR, *args], input=entree, capture_output=True, text=True,
                          timeout=60)


def _deposer(contenu: str) -> str:
    _exec("sh", "-c", "cat > /var/ossec/etc/rules/keryx_ACME.xml && chown wazuh:wazuh /var/ossec/etc/rules/keryx_ACME.xml",
          entree=contenu)
    r = _exec("/var/ossec/bin/wazuh-analysisd", "-t")
    return r.stdout + r.stderr if r.returncode else ""


def _regle(evenement: str, agent: str) -> tuple[str, int]:
    req = json.dumps({"version": 1, "command": "log_processing", "parameters": {
        "event": evenement, "log_format": "syslog", "location": f"({agent}) any->/var/log/auth.log"}})
    out = json.loads(_exec("/var/ossec/framework/python/bin/python3", "-c", LOGTEST, req).stdout)
    r = out["data"]["output"]["rule"]
    return r["id"], int(r["level"])


def test_fichier_genere_charge_et_applique_par_wazuh():
    def r(ref, type_, definition):
        return N(ref=ref, type=type_, rule_id="5760", definition=definition)
    regles = [
        ("ACME-R1", wazuh_xml.regle(r("ACME-R1", "exception", {"agents": ["web01"], "ips": ["10.1.2.0/24"]}),
                                    numero=110001, partage=True, agents_client={"web01", "db01"})),
        ("ACME-R2", wazuh_xml.regle(r("ACME-R2", "niveau", {"niveau_cible": "high"}), numero=110002, partage=True,
                                    agents_client={"db01"}, description="sshd: authentication failed.")),
        ("ACME-R3", wazuh_xml.regle(r("ACME-R3", "exception", {"champs": [{"nom": "data.dstuser", "valeur": "svc-é<&>"}]}),
                                    numero=110003, partage=False, agents_client=set())),
    ]
    contenu, _ = wazuh_xml.fichier("ACME", regles)
    try:
        assert _deposer(contenu) == ""
        assert _regle(SSHD.format(h="web01", u="root", ip="10.1.2.3"), "web01") == ("110001", 0)
        assert _regle(SSHD.format(h="web02", u="root", ip="10.1.2.3"), "web02") == ("5760", 5)
        assert _regle(SSHD.format(h="web01", u="root", ip="10.9.9.9"), "web01") == ("5760", 5)
        assert _regle(SSHD.format(h="db01", u="root", ip="10.9.9.9"), "db01") == ("110002", 10)
        assert _regle(SSHD.format(h="db01", u="svc-é<&>", ip="10.9.9.9"), "db01") == ("110003", 0)   # exception d'abord
        assert _regle(SSHD.format(h="db01", u="svc-e<&>", ip="10.9.9.9"), "db01") == ("110002", 10)
        assert _deposer("") == ""                                                    # fichier vide : accepté
        assert _regle(SSHD.format(h="web01", u="root", ip="10.1.2.3"), "web01") == ("5760", 5)
    finally:
        _exec("rm", "-f", "/var/ossec/etc/rules/keryx_ACME.xml")
