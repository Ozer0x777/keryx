"""Description OpenAPI et ordre de résolution des routes figés (ADR-0041, découpage de keryx/api.py).

La référence tests/data/openapi-reference.json est produite par scripts/reference_openapi.py --ecrire. Un changement
de l'API (route, paramètre, schéma, code de réponse, ordre des routes, dépendance, intergiciel, gestionnaire
d'exceptions) fait échouer ce test : s'il est voulu, régénérer la référence et relire sa différence.
"""
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location("reference_openapi",
                                              Path(__file__).parents[1] / "scripts" / "reference_openapi.py")
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)


def test_l_application_est_conforme_a_la_reference():
    attendu = ref.REFERENCE.read_text(encoding="utf-8")
    obtenu = ref.produire()
    assert obtenu == attendu, (
        "La description de l'API ou l'ordre des routes a changé. Si c'est voulu : "
        "python scripts/reference_openapi.py --ecrire, puis relire la différence.\n" + ref.difference(attendu, obtenu))


def test_la_reference_couvre_toute_l_application():
    """Garde-fou sur la référence elle-même : elle contient bien les routes, leur ordre et ce qui les entoure."""
    r = json.loads(ref.REFERENCE.read_text(encoding="utf-8"))
    chemins = [x["chemin"] for x in r["routes"]]
    assert len(r["routes"]) > 170 and len(r["openapi"]["paths"]) > 120
    # La route de l'interface attrape tout chemin : elle doit rester la dernière.
    assert chemins[-1] == "/{full_path:path}" and chemins.index("/healthz") < chemins.index("/api/v1/auth/login")
    # Chemin fixe déclaré avant le chemin à paramètre qui le recouvre.
    assert chemins.index("/api/v1/tickets/counts") < chemins.index("/api/v1/tickets/{ref}")
    assert r["openapi"]["info"]["version"] == "(version)"
    assert [m["classe"] for m in r["intergiciels"]] == ["BodyLimitMiddleware", "BaseHTTPMiddleware"]
    assert [m["classe"] for m in r["autres_modes"]["portail"]["intergiciels"]][-1] == "FiltrePortail"
    assert {g["exception"] for g in r["gestionnaires_exceptions"]} >= {"HTTPException", "RequestValidationError", "Exception"}
    assert r["cycle_de_vie"]["contexte"] == "cycle_de_vie"
    # Un contrôle placé en dépendance (invisible dans OpenAPI) est figé lui aussi.
    revue = next(x for x in r["routes"] if x["chemin"] == "/api/v1/admin/revue-comptes")
    assert revue["dependances"][0]["appel"] == "admin_guard"
