"""Réglage des règles de détection (ADR-0040, lots 3 à 6) : description du réglage indépendante du format des
règles Wazuh, circuit à six états, contrôle des transitions, ouverture automatique au-delà d'un seuil de faux positifs.

[PDIS IV.2.1.i, j, n : historique des règles créées, modifiées ou retirées et motif ; IV.5.1.e : origine de la
demande ; IV.5.1.f : délai de mise à jour après une demande du client ; IV.3.8.g : cloisonnement] La validation est
faite par un manager autre que celui qui a proposé le réglage (séparation des tâches). Keryx n'écrit rien dans Wazuh à
ce stade : le déploiement est déclaré par l'équipe.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from . import audit, portee, regles
from .ids import as_utc, utcnow
from .models import AlerteEcartee, Reglage, ReglageEvent, ReglagePreuve, SystemSetting, Tenant, Ticket, WazuhAgent

log = logging.getLogger("keryx.reglages")

TYPES = ("exception", "niveau", "desactivation", "nouvelle_regle")
# Pas de « wazuh_api » par réglage : l'envoi par Keryx (lot 8) porte sur tout le fichier du client (routes_regles).
APPLICATIONS = ("wazuh_manuel", "keryx")
FIN_MAX_J = 90                 # exception appliquée par Keryx : mise en service de 90 jours au plus, renouvelable
ACTIFS = ("deploye", "verifie")
CRITICITES_PROTEGEES = ("Élevée", "Critique")   # jamais écartées par Keryx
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
    "verifie": ("valide",),    # retrait d'un réglage vérifié (lot 7) : il reste au registre avec sa date de retrait
    "abandonne": (),
}
PLAGE_WAZUH = (110000, 119999)    # numéros des règles Wazuh 4.x générées par Keryx (ADR-0040, lot 5)
TYPES_NUMEROTES = ("exception", "niveau", "desactivation")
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
        return "Une nouvelle rule doit décrire le comportement à détecter."
    return None


def controle_transition(r, cible: str, user, motif: str | None, version: str | None,
                        fin_jours: int | None = None) -> str | None:
    """Refus d'une transition (message), ou None si elle est permise. `user` : rôle et identifiant."""
    if cible not in TRANSITIONS.get(r.statut, ()):
        return f"Passage impossible : {r.statut} vers {cible}."
    manager = user.role == "manager"
    retrait = r.statut in ACTIFS and cible == "valide"
    if cible == "propose":
        if len((r.motif or "").strip()) < MOTIF_MIN:
            return f"Le motif doit compter au moins {MOTIF_MIN} caractères avant de proposer le tuning."
        manque = incomplet(r.type, Definition.model_validate(r.definition or {}))
        if manque:
            return manque
    elif cible == "valide" and not retrait:
        if not manager:
            return "Seul un manager valide un tuning."
        if r.propose_par == user.username:
            return "Le tuning doit être validé par un autre manager que celui qui l'a proposé."
    elif cible in ("a_examiner", "abandonne") or retrait:
        if cible == "abandonne" and not manager and not (r.statut == "a_examiner" and r.cree_par == user.username):
            return "Seul un manager abandonne un tuning (un analyste : le sien, avant qu'il soit proposé)."
        if cible != "abandonne" and not manager:
            return "Seul un manager renvoie ou retire un tuning."
        if len((motif or "").strip()) < COMMENTAIRE_MIN:
            return f"Indiquer le motif (au moins {COMMENTAIRE_MIN} caractères)."
    elif cible == "deploye":
        if r.application == "wazuh_manuel" and not (version or "").strip():
            return "Indiquer la version du jeu de rules déployée chez le client."
        if r.application == "keryx" and not (fin_jours and 1 <= fin_jours <= FIN_MAX_J):
            return f"Indiquer la durée de mise en service, de 1 à {FIN_MAX_J} jours (renouvelable)."
    elif cible == "verifie" and not manager:
        return "Seul un manager déclare un tuning vérifié."
    return None


# ---------------------------------------------------------------- création et historique
CLE_NUMEROTATION = "reglages.numerotation"      # planchers posés après une restauration (keryx/reprise.py)


def _planchers(db: DbSession) -> dict:
    return db.scalar(select(SystemSetting.value).where(SystemSetting.key == CLE_NUMEROTATION)) or {}


def evenement(db: DbSession, r: Reglage, actor: str, action: str, details: dict) -> None:
    """Historique du réglage et journal d'audit (détails masqués à l'Admin : préfixe « reglage. »)."""
    db.add(ReglageEvent(reglage_id=r.id, actor=actor, action=action, details=details))
    audit.record(db, actor, f"reglage.{action}", "reglage", r.ref, r.tenant_id, details)


def nouveau(db: DbSession, tenant: Tenant, *, rule_id: str | None, type: str, origine: str, motif: str,
            definition: dict, cree_par: str, tickets: list[Ticket], application: str = "wazuh_manuel",
            demande_client_at: datetime | None = None, details: dict | None = None) -> Reglage:
    """Ouvre un réglage « à examiner ». Le numéro (`ACME-R3`) est pris sous le verrou du client, le même que celui de
    l'ingestion : deux créations simultanées n'obtiennent pas le même numéro."""
    db.execute(select(Tenant.id).where(Tenant.id == tenant.id).with_for_update(key_share=True))
    seq = max(db.scalar(select(func.max(Reglage.seq)).where(Reglage.tenant_id == tenant.id)) or 0,
              _planchers(db).get("seq", {}).get(tenant.id, 0)) + 1
    now = utcnow()
    r = Reglage(tenant_id=tenant.id, seq=seq, ref=f"{tenant.key}-R{seq}", rule_id=rule_id, type=type,
                application=application, origine=origine, statut="a_examiner", motif=motif, definition=definition,
                demande_client_at=demande_client_at, cree_par=cree_par, created_at=now, updated_at=now)
    db.add(r)
    db.flush()
    for t in tickets:
        db.add(ReglagePreuve(reglage_id=r.id, ticket_id=t.id, ajoute_par=cree_par))
    evenement(db, r, cree_par, "create", {"rule_id": rule_id, "type": type, "origine": origine,
                                          "preuves": [t.ref for t in tickets], **(details or {})})
    return r


# ---------------------------------------------------------------- seuil de faux positifs (lot 4)
# Choix du projet (ADR-0040) : 50 % de faux positifs sur au moins 10 tickets qualifiés en 30 jours, réglable par client.
SEUIL_DEFAUT = {"actif": True, "taux_fp": 50, "min_qualifies": 10, "fenetre_j": 30}
ACTEUR_AUTO = "keryx"
PREUVES_AUTO_MAX = 50


class SeuilIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actif: bool = True
    taux_fp: int = Field(default=50, ge=1, le=100)
    min_qualifies: int = Field(default=10, ge=1, le=1000)
    fenetre_j: int = Field(default=30, ge=1, le=366)


def seuil(t: Tenant) -> dict:
    return {**SEUIL_DEFAUT, **(t.seuil_reglage or {})}


def examiner_seuil(db: DbSession, tenant_id: str, rule_ids: list[str] | None = None,
                   now: datetime | None = None) -> list[Reglage]:
    """Ouvre un réglage « à examiner » (origine « seuil », auteur Keryx) pour chaque règle du client dont le taux de
    faux positifs atteint le seuil sur la fenêtre, avec au moins le nombre de tickets qualifiés demandé.

    Pas de second réglage tant qu'un réglage est en cours sur la règle, ni pendant la fenêtre qui suit un réglage
    vérifié ou abandonné (un abandon n'est pas rouvert dès la qualification suivante). Rien n'est appliqué : le réglage
    suit le circuit habituel (conditions décrites par l'équipe, validation par un manager autre que l'auteur).

    À appeler dans sa propre transaction : le verrou du client est pris d'abord, avant toute ligne de ticket, dans le
    même ordre que l'ingestion."""
    db.execute(select(Tenant.id).where(Tenant.id == tenant_id).with_for_update(key_share=True))
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        return []
    s = seuil(tenant)
    if not s["actif"]:
        return []
    now = now or utcnow()
    debut = now - timedelta(days=s["fenetre_j"])
    une = rule_ids[0] if rule_ids and len(rule_ids) == 1 else None
    ind = regles.indicateurs(db, {tenant.id: tenant}, debut, now + timedelta(seconds=1), rule_id=une)
    crees = []
    for (_, rid), x in sorted(ind.items()):
        if rule_ids and rid not in rule_ids:
            continue
        if x["qualifies"] < s["min_qualifies"] or (x["taux_fp"] or 0) < s["taux_fp"]:
            continue
        existants = db.scalars(select(Reglage).where(Reglage.tenant_id == tenant.id, Reglage.rule_id == rid)).all()
        if any(r.statut not in TERMINAUX for r in existants):
            continue
        if any(fin is not None and as_utc(fin) > debut for r in existants for fin in (r.verifie_at, r.clos_at)):
            continue
        preuves = db.scalars(select(Ticket).where(
            Ticket.tenant_id == tenant.id, Ticket.rule_id == rid, Ticket.verdict == "faux_positif",
            Ticket.created_at >= debut).order_by(Ticket.created_at.desc()).limit(PREUVES_AUTO_MAX)).all()
        motif = (f"Threshold franchi : {x['taux_fp']:g} % de false positives ({x['faux_positifs']} sur {x['qualifies']} "
                 f"tickets qualifiés) sur {s['fenetre_j']} jours, pour un threshold de {s['taux_fp']} % sur au moins "
                 f"{s['min_qualifies']} tickets qualifiés. Tuning ouvert par Keryx : décrire les conditions et "
                 "compléter le motif avant de le proposer.")
        crees.append(nouveau(db, tenant, rule_id=rid, type="exception", origine="seuil", motif=motif, definition={},
                             cree_par=ACTEUR_AUTO, tickets=list(preuves),
                             details={"auto": True, "taux_fp": x["taux_fp"], "faux_positifs": x["faux_positifs"],
                                      "qualifies": x["qualifies"], "averes_180j": x["averes_180j"], "seuil": s}))
    return crees


def balayer(session_factory) -> int:
    """Tâche de fond : repasse tous les clients (un taux peut franchir le seuil quand d'anciens vrais positifs sortent
    de la fenêtre). Un client par transaction ; une erreur sur l'un n'arrête pas les autres."""
    with portee.session_systeme(session_factory, "threshold de false positives des rules") as db:
        ids = db.scalars(select(Tenant.id)).all()
    n = 0
    for tid in ids:
        with portee.session_systeme(session_factory, "threshold de false positives des rules") as db:
            try:
                n += len(examiner_seuil(db, tid))
                db.commit()
            except Exception:  # pragma: no cover - journalisé, le balayage continue
                db.rollback()
                log.exception("Threshold de false positives : client %s", tid)
    return n


# ---------------------------------------------------------------- règle Wazuh générée (lot 5)
class PlageEpuisee(Exception):
    pass


def numero_suivant(db: DbSession) -> int:
    # Plage commune à l'instance : le plus grand numéro se lit sur tous les clients, quelle que soit la portée.
    with portee.systeme(db, "numérotation des rules Wazuh, commune à l'instance"):
        dernier = db.scalar(select(func.max(Reglage.numero_wazuh)))
    n = max(dernier or PLAGE_WAZUH[0] - 1, _planchers(db).get("wazuh", 0)) + 1
    if n > PLAGE_WAZUH[1]:
        raise PlageEpuisee("Plage de numéros de rule réservée à Keryx épuisée (110000 à 119999).")
    return n


def attribuer_numero(db: DbSession, r: Reglage) -> int | None:
    """Numéro de la règle Wazuh du réglage, attribué une fois pour toutes (jamais réutilisé, même après un abandon) :
    une règle retirée reste identifiable dans l'historique du manager. Unique pour tout Keryx, ce qui le rend unique
    sur chaque manager, même partagé entre plusieurs clients. Deux attributions simultanées : la seconde reprend le
    numéro suivant (contrainte d'unicité, point de sauvegarde)."""
    if r.numero_wazuh or r.type not in TYPES_NUMEROTES:
        return r.numero_wazuh
    for _ in range(5):
        n = numero_suivant(db)
        try:
            with db.begin_nested():
                r.numero_wazuh = n
                db.flush()
            return n
        except IntegrityError:
            continue
    raise PlageEpuisee("Attribution du numéro de rule impossible pour l'instant : réessayer.")


def manager_partage(db: DbSession, t: Tenant) -> str | None:
    """Raison de tenir le manager Wazuh du client pour partagé, ou None s'il lui est dédié. Partagé par défaut ; la
    déclaration du manager d'équipe ne suffit pas quand Keryx sait que le manager sert un autre client."""
    if not t.wazuh_manager_dedie:
        return "Manager Wazuh non déclaré dédié à ce client dans la Politique."
    if t.wazuh_api_group:
        return "Un groupe d'agents est déclaré pour ce client (page Endpoints) : son manager sert plusieurs clients."
    if t.wazuh_api_conflit:
        return "Un autre client est relevé sur le même manager Wazuh, sous une autre adresse."
    if t.wazuh_api_url and db.scalar(select(func.count()).select_from(Tenant).where(
            Tenant.id != t.id, Tenant.wazuh_api_url == t.wazuh_api_url)):
        return "Un autre client est relevé sur la même API de manager Wazuh."
    return None


def agents_client(db: DbSession, t: Tenant) -> set[str]:
    """Agents connus du client : relevés dans l'API de son manager (parc) ou vus dans ses tickets."""
    parc = db.scalars(select(WazuhAgent.name).where(WazuhAgent.tenant_id == t.id)).all()
    vus = db.scalars(select(Ticket.agent_name).where(Ticket.tenant_id == t.id, Ticket.agent_name.is_not(None))
                     .distinct()).all()
    return {a for a in (*parc, *vus) if a and re.match(AGENT, a)}


# ---------------------------------------------------------------- exception appliquée par Keryx (lot 6)
def _valeur(alert: dict, chemin: str):
    v = alert
    for k in chemin.split("."):
        if not isinstance(v, dict) or k not in v:
            return None
        v = v[k]
    return v


def correspond(r: Reglage, alert: dict, format: str = "4") -> bool:
    """Mêmes règles qu'une règle Wazuh générée : un agent parmi la liste, une adresse source parmi la liste, et tous
    les champs (comparaison exacte du texte). Les critères de natures différentes se combinent en « et ». Pour un
    finding Wazuh 5 (`format` « 5 »), les champs sont ceux du Wazuh Common Schema (keryx/wazuh_sigma.py)."""
    if format == "5":
        from . import wazuh_sigma       # import tardif : wazuh_sigma importe ce module
        return wazuh_sigma.vise(r.definition, alert)
    d = Definition.model_validate(r.definition or {})
    if not (d.agents or d.ips or d.champs):
        return False          # une exception sans critère ne s'applique jamais
    agent = _valeur(alert, "agent.name")
    if d.agents and agent not in d.agents:
        return False
    if d.ips:
        try:
            ip = ipaddress.ip_address(str(_valeur(alert, "data.srcip") or "").strip())
        except ValueError:
            return False
        if not any(ip in ipaddress.ip_network(n, strict=False) for n in d.ips):
            return False
    for c in d.champs:
        v = _valeur(alert, c.nom)
        if v is None or isinstance(v, (dict, list)) or str(v) != c.valeur:
            return False
    return True


def actifs(db: DbSession, tenant_id: str, rule_id: str, now: datetime) -> list[Reglage]:
    """Exceptions appliquées par Keryx en service sur cette règle : déployées ou vérifiées, avant leur fin."""
    items = db.scalars(select(Reglage).where(
        Reglage.tenant_id == tenant_id, Reglage.rule_id == rule_id, Reglage.application == "keryx",
        Reglage.type == "exception", Reglage.statut.in_(ACTIFS)).order_by(Reglage.seq)).all()
    return [r for r in items if r.fin_at is not None and as_utc(r.fin_at) > now]


def ecarter(db: DbSession, tenant_id: str, alert: dict, *, rule_id: str, criticite: str, agent_name: str | None,
            raw: str, sha256: str, wazuh_id: str | None, now: datetime, actor: str, format: str = "4",
            origine: str | None = None) -> Reglage | None:
    """Écarte l'alerte si une exception appliquée par Keryx la vise : ni ticket ni notification, mais l'alerte est
    conservée, rattachée au réglage, et l'écart est inscrit au journal d'audit. Jamais pour une criticité Élevée ou
    Critique. Appelée sous le verrou d'ingestion du client."""
    if criticite in CRITICITES_PROTEGEES:
        return None
    r = next((x for x in actifs(db, tenant_id, rule_id, now) if correspond(x, alert, format)), None)
    if r is None:
        return None
    db.add(AlerteEcartee(reglage_id=r.id, tenant_id=tenant_id, wazuh_id=wazuh_id, origine=origine, sha256=sha256, received_at=now,
                         payload=raw, rule_id=rule_id, agent_name=agent_name, criticite=criticite))
    audit.record(db, actor, "reglage.alerte_ecartee", "reglage", r.ref, tenant_id,
                 {"rule_id": rule_id, "agent": agent_name, "alert_sha256": sha256, "wazuh_id": wazuh_id})
    return r
