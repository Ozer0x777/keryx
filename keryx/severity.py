"""Criticité initiale (automatique, depuis Wazuh) et gravité qualifiée (analyste).

[PDIS IV.2.1.q] qualification vrai/faux positif, gravité, impact.
[PDIS IV.2.1.e, r, s] échelle définie avec le client (ISO/IEC 27035 recommandée) :
la grille par défaut croise dommages × importance ; chaque client peut avoir la sienne.
Note : la grille par défaut n'a pas été confrontée au texte (payant) de l'ISO/IEC 27035.
"""
from __future__ import annotations

# Niveaux Wazuh 0-16 (documentation « Rules classification »).
_LEVEL_BANDS = ((14, "Critique"), (12, "Élevée"), (10, "Moyenne"), (7, "Faible"))

DOMMAGES = ("limites", "significatifs", "graves")
IMPORTANCES = ("standard", "sensible", "vital")

DEFAULT_GRID: dict[str, dict[str, str]] = {
    "limites":       {"standard": "Faible",  "sensible": "Moyenne", "vital": "Élevée"},
    "significatifs": {"standard": "Moyenne", "sensible": "Élevée",  "vital": "Critique"},
    "graves":        {"standard": "Élevée",  "sensible": "Critique", "vital": "Critique"},
}


def criticite_initiale(level: int, min_level: int = 7) -> str | None:
    """None = sous le seuil, aucun ticket."""
    if level < min_level:
        return None
    for threshold, label in _LEVEL_BANDS:
        if level >= threshold:
            return label
    return "Faible"


def gravite(dommages: str, importance: str, grid: dict | None = None) -> str:
    if dommages not in DOMMAGES:
        raise ValueError(f"dommages invalide : {dommages}")
    if importance not in IMPORTANCES:
        raise ValueError(f"importance invalide : {importance}")
    g = grid or DEFAULT_GRID
    return g[dommages][importance]


# Libellés affichés : les valeurs enregistrées restent en français (base, API, IODEF).
LIBELLES = {"Faible": "Low", "Moyenne": "Medium", "Élevée": "High", "Critique": "Critical"}

_RANK = {"Faible": 1, "Moyenne": 2, "Élevée": 3, "Critique": 4}


def propose_dommages(criticite: str | None, importance: str, grid: dict | None = None) -> str | None:
    """Proposition de dommages pour l'analyste (ADR-0028), jamais appliquée sans son clic : les dommages dont la
    gravité, selon la grille du client et l'importance de l'équipement, est la plus proche de la criticité initiale
    (niveau de la règle Wazuh). À égalité, les dommages les plus faibles : la proposition ne surévalue pas."""
    if criticite not in _RANK or importance not in IMPORTANCES:
        return None
    target = _RANK[criticite]
    return min(DOMMAGES, key=lambda d: (abs(_RANK[gravite(d, importance, grid)] - target), DOMMAGES.index(d)))


# Wazuh 5 (ADR-0047, décision du mainteneur du 23/12/2026) : cinq niveaux en mots. `high` vaut Moyenne par défaut :
# tout `high` en Élevée rendrait le retour d'expérience obligatoire sur trop de tickets ; les règles importantes sont
# remontées par la criticité imposée par règle (Politique du client). Sous le seuil d'entrée : pas de ticket.
NIVEAUX_WAZUH5 = ("informational", "low", "medium", "high", "critical")
_CRITICITE_WAZUH5 = {"informational": "Faible", "low": "Faible", "medium": "Faible", "high": "Moyenne", "critical": "Critique"}


def criticite_wazuh5(niveau: str, seuil: str = "medium") -> str | None:
    """Criticité initiale d'un finding Wazuh 5. None = sous le seuil d'entrée (`medium` par défaut), aucun ticket."""
    if niveau not in NIVEAUX_WAZUH5:
        return None
    seuil = seuil if seuil in NIVEAUX_WAZUH5 else "medium"
    if NIVEAUX_WAZUH5.index(niveau) < NIVEAUX_WAZUH5.index(seuil):
        return None
    return _CRITICITE_WAZUH5[niveau]


def importance_from_alert(alert: dict) -> str:
    """Importance de l'équipement lue dans le label d'agent Wazuh « importance »
    (section <labels> d'ossec.conf, reprise dans les alertes 4.x). Par défaut : standard."""
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    labels = agent.get("labels") or alert.get("labels") or {}
    if not isinstance(labels, dict):
        return "standard"
    value = str(labels.get("importance", "")).strip().lower()
    return value if value in IMPORTANCES else "standard"


def importance_equipement(tenant, agent_name: str | None, label: str | None = None) -> tuple[str, str]:
    """Importance d'un équipement et sa provenance (ADR-0047, qui complète l'ADR-0003), dans cet ordre :
    1. « fiche » : la valeur réglée dans Keryx sur la fiche de l'agent (parc), par client ;
    2. « label » : le label d'agent Wazuh 4.x « importance » porté par l'alerte, si la fiche ne dit rien ;
    3. « defaut » : standard.
    La fiche prime : elle est réglée par le manager d'équipe avec le client, tracée, et ne dépend pas de la version de
    Wazuh (les labels d'agent n'existent plus en Wazuh 5)."""
    fiche = (getattr(tenant, "importance_equipements", None) or {}).get(agent_name or "")
    if fiche in IMPORTANCES:
        return fiche, "fiche"
    if label in IMPORTANCES:
        return label, "label"
    return "standard", "defaut"


def is_rex_required(severity: str | None) -> bool:
    return severity in ("Élevée", "Critique")


def niveau(valeur: str | None) -> str | None:
    """Libellé affiché d'une severity ou d'une criticality ; la valeur enregistrée ne change pas."""
    return LIBELLES.get(valeur, valeur)
