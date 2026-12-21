"""Réglage des règles de détection (ADR-0040, lot 3) : description du réglage indépendante du format des règles
Wazuh, circuit à six états, contrôle des transitions.

[PDIS IV.2.1.i, j, n : historique des règles créées, modifiées ou retirées et motif ; IV.5.1.e : origine de la
demande ; IV.5.1.f : délai de mise à jour après une demande du client ; IV.3.8.g : cloisonnement] La validation est
faite par un manager autre que celui qui a proposé le réglage (séparation des tâches). Keryx n'écrit rien dans Wazuh à
ce stade : le déploiement est déclaré par l'équipe.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

TYPES = ("exception", "niveau", "desactivation", "nouvelle_regle")
APPLICATIONS = ("wazuh_manuel",)          # « keryx » (lot 6) et « wazuh_api » (lot 8) viendront ensuite
ORIGINES = ("faux_positifs", "demande_client", "veille", "seuil", "autre")
STATUTS = ("a_examiner", "propose", "valide", "deploye", "verifie", "abandonne")
TERMINAUX = ("verifie", "abandonne")
# Niveaux exprimés dans l'échelle de Wazuh 5 (informational à critical) : le générateur 4.x les traduira en nombres.
NIVEAUX = ("informational", "low", "medium", "high", "critical")
TRANSITIONS = {
    "a_examiner": ("propose", "abandonne"),
    "propose": ("valide", "a_examiner", "abandonne"),
    "valide": ("deploye", "abandonne"),
    "deploye": ("verifie", "valide"),
    "verifie": (),
    "abandonne": (),
}
MOTIF_MIN = 20         # motif d'un réglage proposé
COMMENTAIRE_MIN = 10   # renvoi, retrait, abandon
_CONTROLE = re.compile(r"[\x00-\x1f\x7f]")
AGENT = r"^[A-Za-z0-9._-]{1,128}$"


class Champ(BaseModel):
    model_config = ConfigDict(extra="forbid")
    nom: str = Field(pattern=r"^[A-Za-z0-9_.]{1,128}$")
    valeur: str = Field(min_length=1, max_length=200)

    @field_validator("valeur")
    @classmethod
    def _sans_controle(cls, v: str) -> str:
        if _CONTROLE.search(v):
            raise ValueError("caractère de contrôle refusé")
        return v


class Definition(BaseModel):
    """Conditions typées du réglage. Aucune n'est du texte libre recopié tel quel dans une règle Wazuh : le
    générateur (lot 5) construira la règle à partir de ces valeurs contrôlées."""
    model_config = ConfigDict(extra="forbid")
    agents: list[str] = Field(default_factory=list, max_length=50)
    ips: list[str] = Field(default_factory=list, max_length=50)
    champs: list[Champ] = Field(default_factory=list, max_length=10)
    niveau_cible: Literal["informational", "low", "medium", "high", "critical"] | None = None
    description: str | None = Field(default=None, max_length=500)

    @field_validator("agents")
    @classmethod
    def _agents(cls, v: list[str]) -> list[str]:
        for a in v:
            if not re.match(AGENT, a):
                raise ValueError(f"nom d'agent invalide : {a[:40]}")
        return sorted(set(v))

    @field_validator("ips")
    @classmethod
    def _ips(cls, v: list[str]) -> list[str]:
        out = []
        for x in v:
            try:
                out.append(str(ipaddress.ip_network(x.strip(), strict=False)))
            except ValueError as exc:
                raise ValueError(f"adresse ou réseau IP invalide : {x[:40]}") from exc
        return sorted(set(out))

    @field_validator("description")
    @classmethod
    def _description(cls, v: str | None) -> str | None:
        if v is not None and _CONTROLE.search(v.replace("\n", " ")):
            raise ValueError("caractère de contrôle refusé")
        return v.strip() if v else None


def incomplet(type_: str, d: Definition) -> str | None:
    """Ce qui manque pour proposer le réglage, ou None."""
    if type_ == "exception" and not (d.agents or d.ips or d.champs):
        return "Une exception doit viser au moins un agent, une adresse IP ou un champ."
    if type_ == "niveau" and not d.niveau_cible:
        return "Un changement de niveau doit indiquer le niveau visé."
    if type_ == "nouvelle_regle" and not d.description:
        return "Une nouvelle règle doit décrire le comportement à détecter."
    return None


def controle_transition(r, cible: str, user, motif: str | None, version: str | None) -> str | None:
    """Refus d'une transition (message), ou None si elle est permise. `user` : rôle et identifiant."""
    if cible not in TRANSITIONS.get(r.statut, ()):
        return f"Passage impossible : {r.statut} vers {cible}."
    manager = user.role == "manager"
    retrait = r.statut == "deploye" and cible == "valide"
    if cible == "propose":
        if len((r.motif or "").strip()) < MOTIF_MIN:
            return f"Le motif doit compter au moins {MOTIF_MIN} caractères avant de proposer le réglage."
        manque = incomplet(r.type, Definition.model_validate(r.definition or {}))
        if manque:
            return manque
    elif cible == "valide" and not retrait:
        if not manager:
            return "Seul un manager valide un réglage."
        if r.propose_par == user.username:
            return "Le réglage doit être validé par un autre manager que celui qui l'a proposé."
    elif cible in ("a_examiner", "abandonne") or retrait:
        if cible == "abandonne" and not manager and not (r.statut == "a_examiner" and r.cree_par == user.username):
            return "Seul un manager abandonne un réglage (un analyste : le sien, avant qu'il soit proposé)."
        if cible != "abandonne" and not manager:
            return "Seul un manager renvoie ou retire un réglage."
        if len((motif or "").strip()) < COMMENTAIRE_MIN:
            return f"Indiquer le motif (au moins {COMMENTAIRE_MIN} caractères)."
    elif cible == "deploye":
        if r.application == "wazuh_manuel" and not (version or "").strip():
            return "Indiquer la version du jeu de règles déployée chez le client."
    elif cible == "verifie" and not manager:
        return "Seul un manager déclare un réglage vérifié."
    return None
