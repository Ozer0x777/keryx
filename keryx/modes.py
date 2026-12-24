"""Modes de déploiement (ADR-0027) : un seul code, trois modes.

- `tout-en-un` (défaut) : l'équipe et les clients sur la même instance, cloisonnement logique par client
  (PDIS IV.3.8.g). Ne répond pas au cloisonnement en zones du référentiel (liste publiée : docs/deploiement-docker.md, section 6).
- `console` : zone d'analyse (IV.3.8.b). L'équipe seulement : le rôle Client ne s'y connecte pas, ses comptes y sont
  gérés par l'Admin sans aucun secret (IV.3.13.c).
- `portail` : zone d'échange d'un seul client (IV.3.13.b). Le rôle Client seulement, et les seules routes dont il a
  besoin (IV.3.13.e, f) : aucune route d'équipe, d'administration ni d'ingestion n'y répond, même pour refuser. Aucun
  compte d'administration (guide ANSSI-PA-022 v3.0, R56) : un portail s'exploite en ligne de commande.
"""
from __future__ import annotations

import re

from starlette.responses import JSONResponse

TOUT_EN_UN, CONSOLE, PORTAIL = "tout-en-un", "console", "portail"
MODES = (TOUT_EN_UN, CONSOLE, PORTAIL)

# Rôles qui se connectent, par mode.
ROLES = {
    TOUT_EN_UN: ("admin", "manager", "analyst", "client"),
    CONSOLE: ("admin", "manager", "analyst"),
    PORTAIL: ("client",),
}

_ID = r"[^/]+"
# Routes du portail : (méthodes, chemin). Ce sont les routes que l'interface du rôle Client appelle ; toute autre route
# de l'API reçoit 404 sur un portail, avant toute authentification.
_PORTAIL = [
    ("GET", r"/healthz"),
    ("GET", r"/readyz"),
    ("GET", r"/api/v1/auth/providers"),
    ("POST", r"/api/v1/auth/(?:login|totp|logout|enroll/start|enroll/finish|webauthn/begin|webauthn/finish)"),
    ("GET", r"/api/v1/me"),
    ("POST", r"/api/v1/me/(?:password|recovery-codes|webauthn/register/begin|webauthn/register/finish)"),
    ("GET PUT", r"/api/v1/me/preferences"),
    ("GET", r"/api/v1/me/webauthn"),
    ("DELETE", rf"/api/v1/me/webauthn/{_ID}"),
    ("GET DELETE", r"/api/v1/me/sessions"),
    ("DELETE", rf"/api/v1/me/sessions/{_ID}"),
    ("GET POST", r"/api/v1/me/filters"),
    ("DELETE", rf"/api/v1/me/filters/{_ID}"),
    ("GET", r"/api/v1/client/accueil"),
    ("GET", r"/api/v1/notifications(?:/count)?"),
    ("POST", r"/api/v1/notifications/read"),
    ("GET", r"/api/v1/tickets"),
    ("GET", rf"/api/v1/tickets/{_ID}"),
    ("GET", rf"/api/v1/tickets/{_ID}/events"),
    ("GET POST", rf"/api/v1/tickets/{_ID}/comments"),
    ("POST", rf"/api/v1/tickets/{_ID}/(?:attachments|etat-client)"),
    ("PATCH", rf"/api/v1/tickets/{_ID}/(?:actions-client|mesures)/{_ID}"),
    ("GET", rf"/api/v1/attachments/{_ID}/(?:content|timestamps)"),
    ("GET", rf"/api/v1/timestamps/{_ID}/token"),
    ("POST", rf"/api/v1/timestamps/{_ID}/verify"),
    ("GET", r"/api/v1/parc"),
    ("GET", rf"/api/v1/parc/{_ID}/agents/{_ID}"),
    ("GET", r"/api/v1/reports/period(?:\.pdf)?"),
]
_PORTAIL_RE = [(frozenset(m.split()), re.compile(p + r"\Z")) for m, p in _PORTAIL]


def valider(mode: str, portail_client: str | None) -> None:
    if mode not in MODES:
        raise RuntimeError(f"KERYX_MODE inconnu : « {mode} » (attendu : {', '.join(MODES)}).")
    if mode == PORTAIL and not portail_client:
        raise RuntimeError("KERYX_MODE=portail exige KERYX_PORTAIL_CLIENT (clé du client servi par ce portail).")
    if mode != PORTAIL and portail_client:
        raise RuntimeError("KERYX_PORTAIL_CLIENT ne sert qu'en mode portail.")


def route_du_portail(method: str, path: str) -> bool:
    """La route est-elle servie par un portail ? HEAD suit GET."""
    m = "GET" if method == "HEAD" else method
    return any(m in methods and rx.match(path) for methods, rx in _PORTAIL_RE)


def role_admis(mode: str, role: str) -> bool:
    return role in ROLES[mode]


class FiltrePortail:
    """Intergiciel ASGI du mode portail : les chemins de l'API hors de la liste reçoivent 404 sans être lus. Le reste
    (interface web, fichiers statiques) passe : l'interface n'affiche au client que ce que l'API lui rend."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            path = scope.get("path", "")
            if (path.startswith("/api/") or path in ("/healthz", "/readyz")) and not route_du_portail(scope["method"], path):
                await JSONResponse({"type": "about:blank", "title": "Introuvable", "status": 404,
                                    "detail": "Ressource introuvable."}, status_code=404,
                                   media_type="application/problem+json")(scope, receive, send)
                return
        await self.app(scope, receive, send)
