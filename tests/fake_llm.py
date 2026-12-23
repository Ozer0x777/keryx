"""Faux serveur de modèle de langage local, pour les tests de l'appel sortant de l'analyse (ADR-0039). Aucun service
externe.

Serveur HTTP sur la boucle locale qui imite le seul appel que Keryx émet : `POST /v1/chat/completions` (API compatible
OpenAI). Ce n'est PAS un modèle : il vérifie la tenue de Keryx face à un serveur défaillant ou malveillant
(redirections, réponse au goutte à goutte, réponse géante, réponse hostile réglée par le test), pas la qualité d'une
analyse.

Trois pièces : `FakeLlm` (le serveur du modèle), `Temoin` (un second serveur, d'une autre origine, qui enregistre tout
ce qu'il reçoit : cible des redirections, ou faux mandataire) et `FauxFtp` (une prise en écoute qui compte les
connexions : cible d'une redirection vers ftp://).
"""
from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CLE = "CLE-SECRETE-DU-MODELE"
REDIRECTIONS = (301, 302, 303, 307, 308)


def reponse_modele(fait: str = "Échecs d'authentification SSH pour root.") -> bytes:
    """Réponse valide d'un serveur compatible OpenAI, au format attendu par Keryx."""
    contenu = {"faits": [{"fait": fait, "champ": "data.srcuser"}],
               "questions": [{"question": "Qui a tenté ces connexions ?", "verification": "Chercher une connexion réussie ensuite.",
                              "raisonnement": "Le fait 1 montre des échecs répétés."}],
               "confiance": "moyenne", "elements_manquants": [], "demande_logs": None}
    return json.dumps({"choices": [{"message": {"content": json.dumps(contenu, ensure_ascii=False)}, "finish_reason": "stop"}],
                       "usage": {"prompt_tokens": 1200}}).encode()


def enveloppe(contenu, **message) -> bytes:
    """Réponse d'un serveur compatible OpenAI autour d'un contenu choisi par le test (objet, liste ou texte brut).
    message : clés ajoutées au message (tool_calls, function_call…), comme le ferait un modèle hostile."""
    texte = contenu if isinstance(contenu, str) else json.dumps(contenu, ensure_ascii=False)
    return json.dumps({"choices": [{"message": {"role": "assistant", "content": texte, **message}, "finish_reason": "stop"}],
                       "usage": {"prompt_tokens": 1200}}).encode()


class _Serveur:
    def __init__(self, handler, port: int = 0):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
        self.httpd.daemon_threads = True
        self.httpd.handle_error = lambda *a: None
        self.stopped = False
        self.port = self.httpd.server_port
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def stop(self) -> None:
        if self.stopped:
            return
        self.stopped = True
        if self.thread.is_alive():
            self.httpd.shutdown()
        self.httpd.server_close()


class Temoin(_Serveur):
    """Second serveur : enregistre chaque requête reçue (méthode, chemin, en-têtes, taille du corps) et répond par une
    analyse valide, signée « TEMOIN ». Si Keryx suivait une redirection ou passait par un mandataire, il le verrait, et
    sa réponse serait prise pour celle du modèle. `url_autre_origine` : le même serveur sous le nom localhost."""

    def __init__(self, port: int = 0):
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _tout(self):
                n = int(self.headers.get("Content-Length") or 0)
                corps = self.rfile.read(n) if n else b""
                outer.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers),
                                       "authorization": self.headers.get("Authorization"), "octets": len(corps)})
                body = reponse_modele("Réponse du TEMOIN, pas du modèle.")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_HEAD = do_CONNECT = _tout

        super().__init__(Handler, port)
        self.url_autre_origine = f"http://localhost:{self.port}"


class FauxFtp:
    """Prise TCP en écoute sur la boucle locale : compte les connexions reçues (aucun protocole n'est parlé)."""

    def __init__(self):
        self.connexions = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.url = f"ftp://127.0.0.1:{self.port}/vol"
        self._fin = threading.Event()
        self.thread = threading.Thread(target=self._ecouter, daemon=True)
        self.thread.start()

    def _ecouter(self) -> None:
        while not self._fin.is_set():
            try:
                c, _ = self.sock.accept()
            except OSError:
                continue
            self.connexions += 1
            c.close()

    def stop(self) -> None:
        self._fin.set()
        self.thread.join(2)
        self.sock.close()


class FakeLlm(_Serveur):
    """Modes : ok | redirect_301 | redirect_302 | redirect_303 | redirect_307 | redirect_308 | redirect_ftp | lent
    (corps au goutte à goutte) | lent_entetes (en-têtes au goutte à goutte) | geant (plus de 4 Mo) | junk | 503.
    `cible` : adresse envoyée dans Location par les modes de redirection. `requests` garde chaque requête reçue ;
    `corps_recus` garde le JSON de chaque requête. `reponse` : corps renvoyé à la place de l'analyse valide, en mode
    ok (réponse hostile du modèle : voir `enveloppe`)."""

    def __init__(self, port: int = 0, cible: str = "http://localhost:9/vol"):
        self.mode, self.cible, self.requests = "ok", cible, []
        self.reponse: bytes | None = None
        self.corps_recus: list = []
        self.goutte_s, self.duree_lente_s = 0.2, 8.0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _send(self, status: int, body: bytes, headers: dict | None = None):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:      # le client a coupé (réponse trop grande, délai) : rien à faire
                    pass

            def _goutte(self, octets: bytes) -> None:
                """Un octet toutes les goutte_s secondes, jusqu'à duree_lente_s ou jusqu'au départ du client."""
                fin = time.monotonic() + outer.duree_lente_s
                self.close_connection = True
                try:
                    while time.monotonic() < fin and not outer.stopped:
                        self.wfile.write(octets)
                        self.wfile.flush()
                        time.sleep(outer.goutte_s)
                except OSError:
                    pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                corps = self.rfile.read(n) if n else b""
                outer.requests.append({"method": "POST", "path": self.path, "headers": dict(self.headers),
                                       "authorization": self.headers.get("Authorization"), "octets": len(corps)})
                try:
                    outer.corps_recus.append(json.loads(corps))
                except ValueError:
                    outer.corps_recus.append(None)
                mode = outer.mode
                if mode.startswith("redirect_"):
                    ftp = mode == "redirect_ftp"
                    return self._send(302 if ftp else int(mode.rsplit("_", 1)[1]), b"", {"Location": outer.cible})
                if mode == "503":
                    return self._send(503, b'{"error": {"message": "Loading model"}}')
                if mode == "junk":
                    return self._send(200, b"pas du JSON")
                if mode == "geant":
                    return self._send(200, b'{"choices": [], "pad": "' + b"x" * (5 * 1024 * 1024) + b'"}')
                if mode == "lent":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", "4000000")
                    self.end_headers()
                    return self._goutte(b" ")
                if mode == "lent_entetes":
                    self.wfile.write(b"HTTP/1.1 200 OK\r\n")
                    return self._goutte(b"X-Attente: 1\r\n")
                self._send(200, outer.reponse if outer.reponse is not None else reponse_modele())

            def do_GET(self):
                outer.requests.append({"method": "GET", "path": self.path, "headers": dict(self.headers),
                                       "authorization": self.headers.get("Authorization"), "octets": 0})
                self._send(405, b'{"error": {"message": "POST seulement"}}')

        super().__init__(Handler, port)
