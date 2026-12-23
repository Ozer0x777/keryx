"""Faux indexeur Wazuh 5 pour les tests des réglages (ADR-0040, complément du 23/12/2026). Aucun service externe.

Serveur HTTPS local, authentification Basic, et le sous-ensemble que Keryx émet : recherche des règles
(`wazuh-threatintel-rules`), des copies Security Analytics (`.opensearch-sap-custom-rules-config`) et des
intégrations, puis l'API Content Manager (modification d'une règle de l'espace Draft, promotion, essai de détection).
Le comportement imité a été relevé sur un indexeur Wazuh 5.0.0 (keryx/wazuh_regles5.py) ; ce n'est pas un Wazuh :
l'évaluation Sigma est réduite à ce que les règles des tests emploient.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import json
import re
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .fake_indexer import make_pki

LECTURE = ("keryx-lecture", "S3cret-indexeur-de-test!")
ECRITURE = ("keryx-regles", "S3cret-ecriture-regles!")
CM = "/_plugins/_content_manager"
INTEGRATION = "11111111-2222-4333-8444-555555555555"


def regle_ssh(ident: str) -> dict:
    """Règle personnalisée type : connexion SSH de root par mot de passe."""
    return {"id": ident, "enabled": True, "level": "medium", "status": "stable",
            "logsource": {"product": "keryx-essai"},
            "metadata": {"title": "SSH root login via password authentication", "author": "SOC", "date": "2026-12-01",
                         "references": ["https://attack.mitre.org/techniques/T1021/004/"]},
            "detection": {"selection_a": {"process.name": ["sshd", "sshd-session"], "user.name": "root",
                                          "message|contains": ["password"], "event.outcome": "success"},
                          "condition": "1 of selection_*"}}


def evenement(agent: str = "srv-001", ip: str = "203.0.113.7", groupes: tuple = ("default",), **champs) -> dict:
    ev = {"event": {"outcome": "success"}, "message": f"Accepted password for root from {ip} port 51234 ssh2",
          "process": {"name": "sshd"}, "user": {"name": "root"}, "source": {"ip": ip},
          "wazuh": {"agent": {"name": agent, "id": "001", "groups": list(groupes)}, "integration": {"name": "keryx-essai"}}}
    for chemin, v in champs.items():
        cur = ev
        parts = chemin.split("__")
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = v
    return ev


# ---------------------------------------------------------------- évaluation Sigma réduite
def _valeurs(ev: dict, chemin: str) -> list[str]:
    cur = ev
    for p in chemin.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return []
        cur = cur[p]
    return [str(x) for x in cur] if isinstance(cur, list) else [str(cur)]


def _motif(v: str) -> re.Pattern:
    out, i = "", 0
    while i < len(v):
        c = v[i]
        if c == "\\" and i + 1 < len(v) and v[i + 1] in "\\*?":
            out += re.escape(v[i + 1])
            i += 2
            continue
        out += ".*" if c == "*" else "." if c == "?" else re.escape(c)
        i += 1
    return re.compile(out, re.S)


def _champ(ev: dict, cle: str, attendu) -> bool:
    nom, _, mod = cle.partition("|")
    vus = _valeurs(ev, nom)
    for a in attendu if isinstance(attendu, list) else [attendu]:
        a = str(a)
        if mod == "cidr":
            for x in vus:
                try:
                    if ipaddress.ip_address(x) in ipaddress.ip_network(a, strict=False):
                        return True
                except ValueError:
                    pass
            continue
        m = _motif(a)
        for x in vus:
            if (mod == "contains" and re.search(m.pattern, x, re.S)) or (mod == "startswith" and m.match(x)) or \
                    (mod == "endswith" and re.search(m.pattern + r"\Z", x, re.S)) or (not mod and m.fullmatch(x)):
                return True
    return False


def _selection(ev: dict, sel: dict) -> bool:
    return all(_champ(ev, k, v) for k, v in sel.items())


def detecte(regle: dict, ev: dict) -> bool:
    det = regle["detection"]
    sels = {k: _selection(ev, v) for k, v in det.items() if k != "condition"}
    jetons = re.findall(r"\(|\)|[A-Za-z0-9_*]+", det["condition"])
    pos = 0

    def atome():
        nonlocal pos
        t = jetons[pos]
        pos += 1
        if t == "(":
            v = ou()
            pos += 1
            return v
        if t == "not":
            return not atome()
        if t in ("1", "all") and jetons[pos] == "of":
            motif = jetons[pos + 1]
            pos += 2
            noms = [k for k in sels if motif == "them" or re.fullmatch(motif.replace("*", ".*"), k)]
            return any(sels[k] for k in noms) if t == "1" else all(sels[k] for k in noms)
        return sels[t]

    def et():
        nonlocal pos
        v = atome()
        while pos < len(jetons) and jetons[pos] == "and":
            pos += 1
            v = atome() and v
        return v

    def ou():
        nonlocal pos
        v = et()
        while pos < len(jetons) and jetons[pos] == "or":
            pos += 1
            v = et() or v
        return v

    return bool(ou()) and regle.get("enabled", True) is not False


class FakeWazuh5:
    def __init__(self, directory):
        self.dir = str(directory)
        self.ca_pem = make_pki(self.dir)
        self.comptes = {LECTURE[0]: (LECTURE[1], "lecture"), ECRITURE[0]: (ECRITURE[1], "ecriture")}
        self.regles: dict[tuple, dict] = {}            # (espace, identifiant) -> document
        self.copies: dict[str, str] = {}               # identifiant Security Analytics -> identifiant Content Manager
        self.integrations = {INTEGRATION: []}
        self.journal: list[tuple] = []
        self.refuser_promotion: str | None = None      # espace dont la promotion échoue
        self.sap_interdit = False
        self.sourd = False                             # l'essai de l'espace Test ignore ce que Keryx a ajouté
        self.server = None

    # -- jeu de données
    def ajouter(self, regle: dict, espaces=("draft", "test", "custom"), copie: str | None = None) -> None:
        for e in espaces:
            self.regles[(e, regle["id"])] = copy.deepcopy(regle)
        if copie:
            self.copies[copie] = regle["id"]
        if "standard" not in espaces:
            self.integrations[INTEGRATION].append(regle["id"])

    def en(self, espace: str, ident: str) -> dict | None:
        return self.regles.get((espace, ident))

    # -- serveur
    def start(self):
        fake = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _send(self, status: int, doc: dict):
                data = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                corps = json.loads(self.rfile.read(n)) if n else {}
                try:
                    user, _, pw = base64.b64decode((self.headers.get("Authorization") or "")[6:]).decode().partition(":")
                except Exception:  # noqa: BLE001
                    user, pw = "", ""
                compte = fake.comptes.get(user)
                if not compte or compte[0] != pw:
                    return self._send(401, {"error": "Unauthorized"})
                fake.journal.append((self.command, self.path.split("?")[0], compte[1]))
                status, doc = fake.repondre(self.command, self.path.split("?")[0], corps, compte[1])
                self._send(status, doc)

            do_GET = do_POST = do_PUT = do_DELETE = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2        # comme un indexeur réel ; pas de TLS 1.0 ni 1.1 (RFC 9325)
        ctx.load_cert_chain(f"{self.dir}/server.pem", f"{self.dir}/server.key")
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()

    def _hit(self, espace: str, d: dict) -> dict:
        sans_dates = {**d, "metadata": {k: v for k, v in d["metadata"].items() if k != "modified"}}
        return {"_index": "wazuh-threatintel-rules-a", "_id": d["id"] if espace == "draft" else f"{espace}-{d['id']}",
                "_source": {"document": d, "space": {"name": espace},
                            "hash": {"sha256": hashlib.sha256(json.dumps(sans_dates, sort_keys=True).encode()).hexdigest()}}}

    def repondre(self, methode: str, chemin: str, corps: dict, role: str) -> tuple[int, dict]:
        if methode == "POST" and chemin == "/wazuh-threatintel-rules/_search":
            ids = corps["query"]["terms"]["document.id"]
            return 200, {"hits": {"hits": [self._hit(e, d) for (e, i), d in sorted(self.regles.items()) if i in ids]}}
        if methode == "POST" and chemin == "/.opensearch-sap-custom-rules-config/_search":
            if self.sap_interdit:
                return 403, {"error": {"reason": "no permissions for [indices:data/read/search]"}, "status": 403}
            return 200, {"hits": {"hits": [{"_id": s, "_source": {"rule": {"document": {"id": c}}}}
                                           for s, c in self.copies.items() if s in corps["query"]["ids"]["values"]]}}
        if methode == "POST" and chemin == "/wazuh-threatintel-integrations/_search":
            f = corps["query"]["bool"]["filter"]
            ids = f[0]["terms"]["document.rules"]
            return 200, {"hits": {"hits": [{"_id": i, "_source": {"document": {"id": i, "rules": r}}}
                                           for i, r in self.integrations.items() if set(r) & set(ids)]}}
        if not chemin.startswith(CM):
            return 404, {"error": "no handler", "status": 404}
        if role != "ecriture":
            return 403, {"error": {"reason": "no permissions for [plugin:content_manager]"}, "status": 403}
        if methode == "PUT" and chemin.startswith(f"{CM}/rules/"):
            ident = chemin.rsplit("/", 1)[1]
            if ("draft", ident) not in self.regles:
                return 400, {"message": f"Rule with ID '{ident}' is not in draft space.", "status": 400}
            r = corps.get("resource")
            if not isinstance(r, dict) or not (r.get("metadata") or {}).get("title") or "detection" not in r:
                return 400, {"message": "Missing [resource] field.", "status": 400}
            hors = sorted({k.split("|")[0] for sel in r["detection"].values() if isinstance(sel, dict) for k in sel
                           if k.startswith("data.")})
            if hors:
                return 400, {"message": "Error in Security Analytics. The following fields are not part of the Wazuh "
                                        f"Common Schema (WCS): {hors}", "status": 400}
            avant = self.regles[("draft", ident)]
            self.regles[("draft", ident)] = {**copy.deepcopy(r), "id": ident, "metadata": {
                **r["metadata"], "date": avant["metadata"].get("date"), "modified": "2026-12-23"}}
            return 200, {"message": ident, "status": 200}
        if methode == "POST" and chemin == f"{CM}/promote":
            ch = corps.get("changes") or {}
            if set(ch) != {"policy", "integrations", "kvdbs", "decoders", "filters", "rules"}:
                return 400, {"message": "All resource type lists (policy, integrations, kvdbs, decoders, filters, rules) "
                                        "are required in changes", "status": 400}
            de = corps.get("space")
            if de == self.refuser_promotion:
                return 500, {"message": "Internal error during promotion.", "status": 500}
            vers = {"draft": "test", "test": "custom"}[de]
            for x in ch["rules"]:
                self.regles[(vers, x["id"])] = copy.deepcopy(self.regles[(de, x["id"])])
            return 200, {"message": "Promotion completed successfully", "status": 200}
        if methode == "POST" and chemin == f"{CM}/logtest/detection":
            if not isinstance(corps.get("input"), dict):
                return 400, {"message": "Invalid 'input' format.", "status": 400}
            if corps.get("integration") not in self.integrations:
                return 400, {"message": f"Integration [{corps.get('integration')}] not found.", "status": 400}
            ms = [{"rule": {"id": i, "title": d["metadata"]["title"], "level": d.get("level")}, "matched_conditions": []}
                  for (e, i), d in sorted(self.regles.items())
                  if e == corps["space"] and i in self.integrations[corps["integration"]]
                  and detecte(self.regles[("custom", i)] if self.sourd and ("custom", i) in self.regles else d, corps["input"])]
            return 200, {"message": {"status": "success", "rules_matched": len(ms), "matches": ms}, "status": 200}
        return 404, {"error": "no handler", "status": 404}
