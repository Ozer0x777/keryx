"""Faux manager Wazuh (API REST, port 55000 en vrai), pour les tests du parc d'agents (ADR-0030) et de l'envoi des règles
(ADR-0040, lot 8 : fichiers de etc/rules, logtest, rechargement). Aucun service externe.

HTTPS local (même fabrique de certificats que le faux indexeur), POST /security/user/authenticate en Basic qui rend
un jeton, GET / (version de l'API) et GET /agents (pages, filtre de groupe) avec le jeton. Ce n'est PAS un Wazuh : il
vérifie le contrat que Keryx émet et sa tenue face à un serveur défaillant ou malveillant, pas la compatibilité avec
un vrai manager (noms de champs, permissions : à valider).
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import os
import ssl
import re
import threading
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

try:
    from .fake_indexer import make_pki
except ImportError:                     # lancé comme script par le banc e2e
    from fake_indexer import make_pki

USER, PASSWORD, TOKEN = "keryx-api", "S3cret-api-de-test!", "jeton-de-test-0123456789"
NOW = dt.datetime.now(dt.timezone.utc)


def iso(when: dt.datetime) -> str:
    return when.replace(microsecond=0).isoformat()


def sample_agents() -> list[dict]:
    """Le manager (000, à ignorer), des agents des groupes « acme » et « delta », dans tous les états."""
    def ag(i, name, status, version, group, keep_h=0.0, add_d=30, osn="Ubuntu", osv="24.04"):
        a = {"id": i, "name": name, "ip": f"10.20.0.{int(i)}", "status": status, "group": ["default", group],
             "node_name": "worker-01", "dateAdd": iso(NOW - dt.timedelta(days=add_d)),
             "os": {"name": osn, "version": osv}}
        if version:
            a["version"] = f"Wazuh v{version}"
        if status != "never_connected":
            a["lastKeepAlive"] = iso(NOW - dt.timedelta(hours=keep_h))
        return a
    return [
        {"id": "000", "name": "wazuh-manager-01", "status": "active", "version": "Wazuh v4.12.0", "group": []},
        ag("001", "srv-ad-01", "active", "4.12.0", "acme", 0.001, osn="Microsoft Windows Server 2022", osv="10.0.20348"),
        ag("002", "srv-web-02", "disconnected", "4.9.2", "acme", 50),
        ag("003", "srv-web-01", "active", "4.11.2", "acme", 0.001),
        ag("004", "pc-rh-03", "disconnected", "4.12.0", "acme", 2),
        ag("005", "pc-dev-12", "never_connected", None, "acme", add_d=6),
        ag("006", "pc-stagiaire-02", "pending", "4.12.0", "acme", 0.01, add_d=0),
        ag("007", "srv-delta-01", "active", "4.12.0", "delta", 0.001),
    ]


class FakeWazuhApi:
    """Modes : ok | 500 | junk | redirect | leak (ignore le filtre de groupe) | no_token | v5_sans_version (manager 5
    dont la version ne se lit pas). `version` « 5.x » : le manager se comporte comme un Wazuh 5 (pas de node_name, pas
    d'agent 000). `requests` garde chaque requête."""

    def __init__(self, directory: str, port: int = 0, agents: list[dict] | None = None, reuse_pki: bool = False):
        self.dir = str(directory)
        # reuse_pki : mêmes autorité et certificat qu'un faux indexeur déjà créé dans ce dossier (une autorité par client).
        self.ca_pem = open(os.path.join(self.dir, "ca.pem")).read() if reuse_pki else make_pki(self.dir)
        self.agents = sample_agents() if agents is None else agents
        self.mode, self.requests, self.version, self.page_max = "ok", [], "4.12.0", 500
        # Envoi des règles (ADR-0040, lot 8) : fichiers de etc/rules, règle d'origine que rend le rejeu, message du
        # rechargement, et comptes acceptés (le compte de lecture du parc et le compte d'écriture des règles).
        self.fichiers: dict[str, str] = {}
        self.logtest_regle, self.logtest_niveau = "5710", 5
        self.reload_msg, self.rechargements = "Ruleset reload request sent successfully.", 0
        self.comptes = {USER: PASSWORD}
        self.close_after_reply = False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _send(self, status: int, obj, headers: dict | None = None):
                body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if outer.close_after_reply:
                    self.send_header("Connection", "close")
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self.do_POST()

            def do_PUT(self):
                self.do_POST()

            def do_DELETE(self):
                self.do_POST()

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body})
                if outer.mode == "redirect":
                    return self._send(302, b"", {"Location": "https://127.0.0.1:1/"})
                url = urlsplit(self.path)
                if url.path == "/security/user/authenticate":
                    accepted = {"Basic " + base64.b64encode(f"{u}:{p}".encode()).decode() for u, p in outer.comptes.items()}
                    if self.headers.get("Authorization") not in accepted:
                        return self._send(401, {"title": "Unauthorized", "error": 401})
                    if outer.mode == "no_token":
                        return self._send(200, {"data": {}, "error": 0})
                    if outer.mode == "jeton_accent":
                        return self._send(200, {"data": {"token": "jeton-é-MARQUEUR"}, "error": 0})
                    if outer.mode == "data_liste":
                        return self._send(200, {"data": ["MARQUEUR"], "error": 0})
                    return self._send(200, {"data": {"token": TOKEN}, "error": 0})
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    return self._send(401, {"title": "Unauthorized", "error": 401})
                if outer.mode == "500":
                    return self._send(500, {"title": "Internal error DETAIL-INTERNE", "error": 500})
                if outer.mode == "junk":
                    return self._send(200, b"pas du JSON")
                if url.path == "/" and outer.mode == "v5_sans_version":
                    return self._send(500, {"title": "Internal error", "error": 500})
                if url.path == "/":
                    return self._send(200, {"data": {"title": "Wazuh API REST", "api_version": outer.version}, "error": 0})
                if url.path == "/agents":
                    q = {k: v[0] for k, v in parse_qs(url.query).items()}
                    # Wazuh 5.0.0 n'a plus le champ node_name : la demande y est refusée. Réponse relevée le 23/12/2026
                    # sur un manager wazuh/wazuh-manager:5.0.0 (400, erreur 1724).
                    cinq = outer.version.startswith("5.") or outer.mode == "v5_sans_version"
                    if cinq and "node_name" in q.get("select", ""):
                        return self._send(400, {
                            "title": "Bad Request", "error": 1724, "remediation": "Please, use only allowed select fields",
                            "detail": "Not a valid select field: Allowed select fields: dateAdd, disconnection_time, group, "
                                      "id, ip, lastKeepAlive, name, os.arch, os.major, os.minor, os.name, os.platform, "
                                      "os.type, os.version, registerIP, status, status_code, version. Fields: node_name"})
                    # Comme le vrai manager (Wazuh 4.14) : un « + » non encodé se lit comme un espace, tri refusé.
                    if "sort" in q and q["sort"].lstrip("+-") not in ("id", "name", "dateAdd", "lastKeepAlive"):
                        return self._send(400, {"title": "Bad Request", "detail": f"Not a valid sort field: {q['sort']!r}",
                                                "error": 400})
                    items = list(outer.agents)
                    if cinq:      # plus d'agent 000 (le manager) ni de nœud par agent en Wazuh 5
                        items = [{k: v for k, v in a.items() if k != "node_name"} for a in items if a.get("id") != "000"]
                    if q.get("group") and outer.mode != "leak":
                        items = [a for a in items if q["group"] in (a.get("group") or [])]
                    off, lim = int(q.get("offset", 0)), min(int(q.get("limit", 500)), outer.page_max)
                    return self._send(200, {"data": {"affected_items": items[off:off + lim], "total_affected_items": len(items),
                                                     "total_failed_items": 0, "failed_items": []}, "error": 0})
                if url.path.startswith("/rules/files/") or url.path.startswith("/logtest") or url.path == "/manager/analysisd/reload":
                    return outer._regles(self, url, body)
                return self._send(404, {"title": "Not found", "error": 404})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.httpd.daemon_threads = True
        self.httpd.handle_error = lambda *a: None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(self.dir, "server.pem"), os.path.join(self.dir, "server.key"))
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.httpd.server_port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    # ---------------------------------------------------------------- envoi des règles (lot 8)
    @staticmethod
    def _echec(code: int, message: str, ident: str) -> dict:
        return {"data": {"affected_items": [], "total_affected_items": 0, "total_failed_items": 1,
                         "failed_items": [{"error": {"code": code, "message": message}, "id": [ident]}]},
                "message": "Could not", "error": 1}

    def _rejeu(self, location: str) -> tuple[str, int]:
        """Comme Wazuh : la première règle fille d'un fichier déposé dont l'if_sid est la règle d'origine et dont la
        location correspond l'emporte (modes : ignore_fichier = le rejeu ne lit pas les fichiers déposés)."""
        if self.mode != "ignore_fichier":
            for contenu in self.fichiers.values():
                for r in ET.fromstring(contenu).iter("rule"):
                    if (r.findtext("if_sid") or "").strip() != self.logtest_regle:
                        continue
                    loc = r.findtext("location")
                    if loc is not None and not re.search(loc, location):
                        continue
                    return r.get("id"), int(r.get("level"))
        return self.logtest_regle, self.logtest_niveau

    def _regles(self, h, url, body: bytes):
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path.startswith("/rules/files/"):
            nom = url.path.rsplit("/", 1)[1]
            if self.mode == "droits_regles":
                return h._send(403, {"title": "Permission Denied", "error": 4000})
            if h.command == "GET":
                if nom not in self.fichiers:
                    return h._send(200, self._echec(1415, f"Rules file not found: {nom}", nom))
                data = self.fichiers[nom].encode()
                h.send_response(200)
                h.send_header("Content-Type", "application/xml; charset=utf-8")
                h.send_header("Content-Length", str(len(data)))
                h.end_headers()
                return h.wfile.write(data)
            if h.command == "PUT":
                if nom in self.fichiers and q.get("overwrite") != "true":
                    return h._send(200, self._echec(1905, "File could not be updated, it already exists", nom))
                if b"<!DOCTYPE" in body or b"<!ENTITY" in body:     # pas d'entités : rien à développer
                    return h._send(200, self._echec(1113, "XML syntax error", nom))
                try:
                    ET.fromstring(body.decode())
                except ET.ParseError:
                    return h._send(200, self._echec(1113, "XML syntax error", nom))
                self.fichiers[nom] = body.decode()
                return h._send(200, {"data": {"affected_items": [f"etc/rules/{nom}"], "total_affected_items": 1,
                                              "total_failed_items": 0, "failed_items": []}, "error": 0})
            if h.command == "DELETE":
                if self.fichiers.pop(nom, None) is None:
                    return h._send(200, self._echec(1906, "File does not exist", nom))
                return h._send(200, {"data": {"affected_items": [f"etc/rules/{nom}"], "total_affected_items": 1,
                                              "total_failed_items": 0, "failed_items": []}, "error": 0})
        if url.path == "/logtest" and h.command == "PUT":
            ev = json.loads(body)
            rid, niveau = self._rejeu(ev.get("location", ""))
            return h._send(200, {"error": 0, "data": {"token": "0a1b2c3d", "messages": [], "alert": niveau > 0,
                                                      "output": {"rule": {"id": rid, "level": niveau}}}})
        if url.path.startswith("/logtest/sessions/") and h.command == "DELETE":
            return h._send(200, {"error": 0, "data": {"messages": ["closed"]}})
        if url.path == "/manager/analysisd/reload" and h.command == "PUT":
            if self.mode == "droits_rechargement":
                return h._send(403, {"title": "Permission Denied", "error": 4000})
            self.rechargements += 1
            return h._send(200, {"data": {"affected_items": [{"name": "manager", "msg": self.reload_msg}],
                                          "total_affected_items": 1, "total_failed_items": 0, "failed_items": []},
                                 "message": "Reload request sent to ", "error": 0})
        return h._send(404, {"title": "Not found", "error": 404})

    def start(self) -> "FakeWazuhApi":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


if __name__ == "__main__":
    # Banc e2e (e2e/harness.mjs, startWazuhApi) : manager 4.14.10 qui accepte le compte d'écriture des règles ; règle
    # d'origine du rejeu : celle du scénario des règles (100777).
    import sys
    directory, port = sys.argv[1], int(sys.argv[2])
    os.makedirs(directory, exist_ok=True)
    fake = FakeWazuhApi(directory, port)
    fake.version, fake.logtest_regle, fake.logtest_niveau = "4.14.10", "100777", 10
    fake.comptes["keryx-regles-e2e"] = "S3cret-ecriture-e2e!"
    print(json.dumps({"url": fake.url, "ca": os.path.join(directory, "ca.pem"), "user": "keryx-regles-e2e",
                      "password": "S3cret-ecriture-e2e!"}), flush=True)
    fake.httpd.serve_forever()
