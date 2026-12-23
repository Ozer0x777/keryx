#!/usr/bin/env python3
"""Référence de la description OpenAPI et de l'ordre de résolution des routes (ADR-0041).

Le fichier tests/data/openapi-reference.json fige ce que l'application expose : la description OpenAPI complète
(chemins, méthodes, paramètres, schémas, codes de réponse, operationId, tags), la liste ordonnée des routes (l'ordre
décide de qui répond à un chemin ambigu), les dépendances de chaque route (un contrôle de rôle placé en dépendance
n'apparaît pas dans OpenAPI), les intergiciels, les gestionnaires d'exceptions et le cycle de vie, dans les trois
modes de déploiement. tests/test_openapi_reference.py compare l'application à ce fichier, à l'octet près.

Une route ajoutée, retirée, déplacée ou modifiée change la référence : on la régénère alors volontairement, on relit
la différence (git diff) et on la valide avec le changement.

Usage :
    python scripts/reference_openapi.py            # compare, code de sortie 1 si l'application diffère de la référence
    python scripts/reference_openapi.py --ecrire   # régénère tests/data/openapi-reference.json

Le numéro de version de Keryx n'est pas figé (info.version vaut « (version) » dans la référence) : une nouvelle
version ne change pas l'API. La description dépend aussi des versions de FastAPI et de Pydantic (requirements.lock) :
après leur mise à jour, régénérer et relire la différence.
"""
import dataclasses
import difflib
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "tests" / "data" / "openapi-reference.json"
MODES = ("tout-en-un", "console", "portail")


def _nom(objet) -> str:
    return getattr(objet, "__name__", None) or type(objet).__name__


def _valeur(v):
    """Forme stable d'une option d'intergiciel : nom d'une fonction, motif d'une expression régulière."""
    if isinstance(v, re.Pattern):
        return v.pattern
    if isinstance(v, (list, tuple)):
        return [_valeur(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _valeur(x) for k, x in v.items()}
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    return _nom(v)


def _dependances(dependant) -> list:
    """Dépendances d'une route, dans l'ordre de résolution, sous-dépendances comprises."""
    return [{"appel": _nom(d.call), **({"dependances": sous} if (sous := _dependances(d)) else {})}
            for d in dependant.dependencies]


def _route(r) -> dict:
    out = {"type": type(r).__name__, "chemin": getattr(r, "path", None), "nom": getattr(r, "name", None)}
    if getattr(r, "methods", None) is not None:
        out["methodes"] = sorted(r.methods)
    if hasattr(r, "dependant"):         # route de l'API
        out["fonction"] = _nom(r.endpoint)
        out["code"] = r.status_code
        out["dans_openapi"] = r.include_in_schema
        out["reponse"] = _nom(r.response_class.value if hasattr(r.response_class, "value") else r.response_class)
        out["dependances"] = _dependances(r.dependant)
    elif hasattr(r, "endpoint"):
        out["fonction"] = _nom(r.endpoint)
    return out


def decrire(app) -> dict:
    """Ce que l'application expose, sous une forme stable d'un lancement à l'autre."""
    openapi = json.loads(json.dumps(app.openapi()))
    openapi["info"]["version"] = "(version)"
    return {
        "openapi": openapi,
        "routes": [_route(r) for r in app.routes],
        # Du plus extérieur au plus intérieur : le premier reçoit la requête en premier.
        "intergiciels": [{"classe": _nom(m.cls), "options": _valeur(dict(m.kwargs))} for m in app.user_middleware],
        "gestionnaires_exceptions": [{"exception": k if isinstance(k, int) else _nom(k), "fonction": _nom(f)}
                                     for k, f in app.exception_handlers.items()],
        "cycle_de_vie": {"contexte": _nom(app.router.lifespan_context),
                         "demarrage": [_nom(f) for f in app.router.on_startup],
                         "arret": [_nom(f) for f in app.router.on_shutdown]},
        "etat": sorted(app.state._state),
    }


def _application(mode: str, dossier: str):
    from keryx import security
    from keryx.api import create_app
    from keryx.config import Settings
    base = Settings(database_url=f"sqlite:///{dossier}/{mode}.db", cookie_secure=False, auto_create_schema=True,
                    public_url="https://keryx.local", secret_key=security.new_secret_key(),
                    attachments_dir=os.path.join(dossier, "pj"), smtp_host=None, clamav_host=None,
                    web_dist=os.path.join(dossier, "sans_interface"), wazuh_agents_poll_s=0, astreinte_tick_s=0,
                    notify_retry_interval_s=0, reglages_seuil_s=0, audit_controle_s=0, taches="api")
    return create_app(dataclasses.replace(base, mode=mode, portail_client="ACME" if mode == "portail" else None))


def produire() -> str:
    """Texte de la référence, calculé sur l'application telle qu'elle est. Les réglages sont ceux des tests, sans
    aucune variable d'environnement KERYX_* : la référence ne dépend pas de la machine."""
    sys.path.insert(0, str(ROOT))
    garde = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("KERYX_")}
    try:
        with tempfile.TemporaryDirectory() as dossier:
            vues = {}
            for mode in MODES:
                app = _application(mode, dossier)
                try:
                    vues[mode] = decrire(app)
                finally:
                    app.state.engine.dispose()
    finally:
        os.environ.update(garde)
        sys.path.remove(str(ROOT))
    reference = {"note": "Fichier produit par scripts/reference_openapi.py --ecrire : ne pas le modifier à la main.",
                 **vues["tout-en-un"], "autres_modes": {}}
    for mode in MODES[1:]:
        vue = vues[mode]
        # Les routes et leur description sont les mêmes dans les trois modes (le portail filtre par un intergiciel) :
        # une empreinte suffit, la différence éventuelle se lit en comparant avec le mode tout-en-un.
        commun = json.dumps({"openapi": vue.pop("openapi"), "routes": vue.pop("routes")}, ensure_ascii=False)
        reference["autres_modes"][mode] = {"openapi_et_routes_sha256": hashlib.sha256(commun.encode()).hexdigest(), **vue}
    return json.dumps(reference, ensure_ascii=False, indent=1) + "\n"


def difference(attendu: str, obtenu: str, lignes: int = 80) -> str:
    diff = list(difflib.unified_diff(attendu.splitlines(), obtenu.splitlines(), "référence", "application", lineterm="", n=2))
    suite = [f"... ({len(diff) - lignes} lignes de plus)"] if len(diff) > lignes else []
    return "\n".join(diff[:lignes] + suite)


def main(argv: list[str]) -> int:
    if argv not in ([], ["--ecrire"]):
        print(__doc__)
        return 2
    obtenu = produire()
    if argv:
        REFERENCE.write_text(obtenu, encoding="utf-8")
        print(f"{REFERENCE.relative_to(ROOT)} régénéré : relire la différence (git diff) avant de valider.")
        return 0
    attendu = REFERENCE.read_text(encoding="utf-8") if REFERENCE.exists() else ""
    if obtenu == attendu:
        print("La description de l'API est conforme à la référence.")
        return 0
    print(difference(attendu, obtenu))
    print("\nL'application diffère de la référence. Changement voulu : python scripts/reference_openapi.py --ecrire")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
