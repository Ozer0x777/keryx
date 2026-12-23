"""Service de l'interface web (application React construite par Vite) : fichiers statiques, icône, page d'accueil.

La dernière route attrape tout chemin que l'API n'a pas reconnu : ce module s'inscrit donc après tous les autres.
"""
from __future__ import annotations

import os
import re

from fastapi import HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles


def register(app, ctx) -> None:
    settings = ctx.settings

    dist = settings.web_dist
    if os.path.isdir(os.path.join(dist, "assets")):
        app.mount("/assets", StaticFiles(directory=os.path.join(dist, "assets")), name="assets")

    @app.get("/favicon.svg", include_in_schema=False)
    def favicon():
        # Seul fichier statique servi à la racine : le reste des chemins à extension reçoit un 404 (voir ci-dessous).
        path = os.path.join(dist, "favicon.svg")
        if not os.path.isfile(path):
            raise HTTPException(404, "Ressource introuvable.")
        return FileResponse(path, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(404, "Ressource introuvable.")
        # Aucune route de l'interface ne commence par un point ni ne se termine par une extension de fichier : ces
        # chemins (/.git, /.env, /x.php, /backup.zip…) reçoivent un vrai 404, pas la page d'accueil avec un statut 200.
        last = full_path.rsplit("/", 1)[-1]
        if any(seg.startswith(".") for seg in full_path.split("/")) or re.search(r"\.[A-Za-z0-9]{1,8}$", last):
            raise HTTPException(404, "Ressource introuvable.")
        index = os.path.join(dist, "index.html")
        if not os.path.isfile(index):
            raise HTTPException(404, "Interface web non construite (voir web/README).")
        return FileResponse(index, headers={"Cache-Control": "no-cache"})
