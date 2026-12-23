r"""Générateur des règles Wazuh 5 à partir des réglages des règles de détection (ADR-0040, complément du 23/12/2026).

En Wazuh 5, une règle est un document Sigma tenu par l'indexeur (API Content Manager) : il n'y a ni règle fille, ni
fichier à déposer, ni niveau 0. Un réglage se traduit donc par une modification de la règle elle-même, que ce module
calcule à partir de la règle lue dans l'indexeur et des valeurs typées du réglage, jamais de texte libre :

- exception : une sélection nommée `keryx_<CLE>_R<n>` et la condition `(<condition d'origine>) and not keryx_<CLE>_R<n>` ;
- changement de niveau : le champ `level` ; désactivation : `enabled: false` ;
- chaque réglage laisse une marque dans `metadata.references` (« Keryx ACME-R3 : exception »), qui garde aussi le
  niveau d'origine : la règle d'origine se retrouve à partir de la règle en place, sans rien garder dans Keryx, et un
  réglage retiré s'efface de la règle à la génération suivante.

Vérifié sur un indexeur Wazuh 5.0.0 (image `wazuh/wazuh-indexer:5.0.0`, 23/12/2026, voir l'ADR-0040) :
- une règle de l'espace Standard ne se modifie pas et ne se désactive pas seule (`PUT /rules/{id}` : 400 « is not
  in draft space ») : Keryx ne génère que pour une règle de l'espace Custom ;
- `wazuh.agent.name` et `wazuh.agent.groups` se comparent à une valeur ou à une liste (« ou ») ; les champs d'une
  même sélection se combinent en « et » ; `source.ip|cidr` accepte une liste de réseaux IPv4 et IPv6 ;
- dans une valeur, `*` et `?` sont des jokers : ils s'écrivent `\*`, `\?` et `\\` pour une comparaison exacte,
  qui est sensible à la casse ; un champ numérique (`source.port`) se compare à sa valeur écrite en texte ;
- un champ hors du Wazuh Common Schema est refusé par l'indexeur à l'écriture (400), `event.original` est accepté
  mais ne correspond jamais (documentation : champ non interrogeable).

[PDIS IV.2.1.i, m, n : règles mises en œuvre par client et historique ; IV.3.8.g : cloisonnement] Sur un indexeur
partagé entre plusieurs clients (cas par défaut), une exception est limitée au groupe d'agents du client, ou à ses
agents connus, et ni le niveau ni l'état de la règle ne changent : ils vaudraient pour tous les clients.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field

from .reglages import NIVEAUX, Definition, incomplet
from .wazuh_xml import A_LA_MAIN, AGENTS_MAX, STATUTS_FICHIER, TYPES_GENERES, NonGenerable, message

__all__ = ["FORMAT", "STATUTS_FICHIER", "Resultat", "fichier", "nom_fichier", "regle", "vise"]

FORMAT = "wazuh5_sigma"
FORMAT_FICHIER = "keryx-wazuh5-regles-v1"
ESPACE_EN_SERVICE = "custom"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CHAMP_AGENT, CHAMP_GROUPE, CHAMP_IP = "wazuh.agent.name", "wazuh.agent.groups", "source.ip"
CHAMPS_IP = ("source.ip", "destination.ip")           # comparés par |cidr (vérifié sur 5.0.0)
_CHAMP = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
# Champs d'une alerte Wazuh 4.x, que le Wazuh Common Schema ne reprend pas sous ce nom.
_CHAMPS_4X = ("data.", "agent.", "rule.", "manager.", "decoder.", "predecoder.", "syscheck.")
_CHAMPS_4X_SEULS = ("full_log", "location", "id", "timestamp", "srcip", "dstip", "srcuser", "dstuser")
_GROUPE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_CONTROLE = re.compile(r"[\x00-\x1f\x7f]")
_NOM = r"keryx_[A-Z0-9]{1,16}_R[0-9]{1,9}"
_SUITE = re.compile(rf"^\((?P<orig>.*)\)(?P<suite>(?: and not {_NOM})+)$", re.S)
_MARQUE = re.compile(r"^Keryx (?P<ref>[A-Z0-9]{1,16}-R[0-9]{1,9}) : (?:exception|desactivation|"
                     r"niveau, origine (?P<niveau>informational|low|medium|high|critical))$")
CHEMIN_REGLE = "/_plugins/_content_manager/rules/{id}"
CONSIGNES = (
    "Pour chaque règle : PUT /_plugins/_content_manager/rules/{id} sur l'indexeur, avec le corps « requete.corps » "
    "(la règle est modifiée dans l'espace Draft, rien ne change en service).",
    "GET /_plugins/_content_manager/promote?space=draft, puis POST /_plugins/_content_manager/promote avec "
    "« space »: « draft » et, dans « changes », ces seules règles sous « rules » (les cinq autres listes vides) : "
    "espace Test.",
    "Essai : POST /_plugins/_content_manager/logtest/detection (« space »: « test », l'intégration de la règle, un "
    "événement normalisé) : la règle ne doit plus correspondre à un événement écarté.",
    "La même promotion avec « space »: « test » met les règles en service (espace Custom). Déclarer ensuite chaque "
    "réglage déployé dans Keryx avec la version indiquée sur la page du fichier.",
)


class Illisible(ValueError):
    """La règle lue dans l'indexeur n'a pas la forme attendue (message pour l'équipe)."""

    def __init__(self, modele: str, **params):
        self.message = message(modele, **params)
        super().__init__(self.message["texte"])


@dataclass
class Resultat:
    rule_id: str                                   # identifiant vu par Keryx (wazuh.rule.id des alertes)
    id: str | None = None                          # identifiant de la règle dans l'API Content Manager
    titre: str = ""
    resource: dict | None = None                   # règle à écrire ; None : rien à écrire
    actuelle: dict | None = None                   # règle en service, sous la même forme
    inclus: list = field(default_factory=list)     # (réglage, avertissements)
    exclus: list = field(default_factory=list)     # (réglage, message)
    retrait: bool = False                          # plus aucun réglage : la règle d'origine est remise

    @property
    def a_jour(self) -> bool:
        return self.resource is not None and self.resource == self.actuelle

    def json(self) -> str:
        return json.dumps({"resource": self.resource}, ensure_ascii=False, indent=2, sort_keys=True)


def nom_fichier(cle: str) -> str:
    return f"keryx_{cle}_wazuh5.json"


def nom_selection(ref: str) -> str:
    return "keryx_" + ref.replace("-", "_")


def litteral(valeur: str) -> str:
    """Valeur comparée exactement : les jokers de Sigma et la barre oblique inverse sont échappés."""
    return re.sub(r"([\\*?])", r"\\\1", valeur)


def _reseau(valeur: str, champ: str) -> str:
    try:
        return str(ipaddress.ip_network(valeur.strip(), strict=False))
    except ValueError as exc:
        raise NonGenerable("Champ « {champ} » : adresse ou réseau IP attendu.", champ=champ) from exc


def selection(d: Definition, *, partage: bool, groupe: str | None, agents_client: set[str]) -> tuple[dict, list[dict]]:
    """Sélection Sigma d'une exception : un agent parmi la liste, une adresse source parmi les réseaux, et tous les
    champs à l'identique. Sur un indexeur partagé, elle est limitée au client."""
    avert: list[dict] = []
    sel: dict = {}
    agents = list(d.agents)
    if partage:
        inconnus = [a for a in agents if a not in agents_client]
        if inconnus:
            raise NonGenerable("Indexeur partagé : agents inconnus de ce client ({agents}). Sur un indexeur partagé, ce "
                               "nom pourrait désigner l'agent d'un autre client.", agents=", ".join(inconnus[:10]))
        if groupe:
            if not _GROUPE.match(groupe):
                raise NonGenerable("Groupe d'agents du client inutilisable dans une règle : le corriger dans le Parc Wazuh.")
            sel[CHAMP_GROUPE] = litteral(groupe)
            avert.append(message("Indexeur partagé : l'exception est limitée au groupe d'agents « {groupe} » de ce client.",
                                 groupe=groupe))
        elif not agents:
            if not agents_client:
                raise NonGenerable("Indexeur partagé et aucun agent connu pour ce client : préciser les agents visés.")
            if len(agents_client) > AGENTS_MAX:
                raise NonGenerable("Indexeur partagé et plus de {n} agents connus pour ce client : préciser les "
                                   "agents visés.", n=AGENTS_MAX)
            agents = sorted(agents_client)
            avert.append(message("Indexeur partagé : l'exception est limitée aux agents connus de ce client ({n}, parc "
                                 "Wazuh et tickets). Un agent ajouté ensuite n'est pas couvert : régénérer.", n=len(agents)))
    if agents:
        sel[CHAMP_AGENT] = [litteral(a) for a in sorted(agents)]
    if d.ips:
        sel[f"{CHAMP_IP}|cidr"] = list(d.ips)
    vus = set()
    for c in sorted(d.champs, key=lambda c: c.nom):
        if c.nom.startswith(_CHAMPS_4X) or c.nom in _CHAMPS_4X_SEULS:
            raise NonGenerable("Champ « {champ} » : c'est un champ d'alerte Wazuh 4.x. En Wazuh 5, indiquer le champ du "
                               "Wazuh Common Schema (source.ip, user.name…) ; pour viser un agent, utiliser la liste "
                               "des agents.", champ=c.nom)
        # Un nom bien formé mais hors du schéma est refusé par l'indexeur à l'écriture (400, essayé sur 5.0.0).
        if not _CHAMP.match(c.nom) or c.nom.startswith("keryx"):
            raise NonGenerable("Champ « {champ} » : nom de champ du Wazuh Common Schema attendu (user.name, par exemple).",
                               champ=c.nom)
        if c.nom == "event.original":
            raise NonGenerable("Champ « {champ} » : il n'est pas interrogeable dans Wazuh 5, une condition sur lui ne "
                               "correspondrait jamais.", champ=c.nom)
        if c.nom in (CHAMP_AGENT, CHAMP_GROUPE, "wazuh.agent.id") or c.nom.startswith("wazuh.rule."):
            raise NonGenerable("Champ « {champ} » : pour viser un agent, utiliser la liste des agents.", champ=c.nom)
        cle = f"{c.nom}|cidr" if c.nom in CHAMPS_IP else c.nom
        if cle in vus or cle in sel:
            raise NonGenerable("Deux conditions portent sur le champ « {champ} » : en garder une seule.", champ=c.nom)
        vus.add(cle)
        sel[cle] = _reseau(c.valeur, c.nom) if c.nom in CHAMPS_IP else litteral(c.valeur)
    if any(not k.endswith("|cidr") for k in sel):
        avert.append(message("Les valeurs sont comparées exactement, majuscules et minuscules comprises."))
    return sel, avert


# ---------------------------------------------------------------- règle d'origine et marques de Keryx
def _equilibre(texte: str) -> bool:
    n = 0
    for c in texte:
        n += (c == "(") - (c == ")")
        if n < 0:
            return False
    return n == 0


def _decomposer(condition: str) -> tuple[str, list[str]]:
    m = _SUITE.match(condition)
    if not m or not _equilibre(m["orig"]):
        return condition, []
    return m["orig"], re.findall(_NOM, m["suite"])


def _composer(orig: str, noms: list[str]) -> str:
    return orig if not noms else f"({orig})" + "".join(f" and not {n}" for n in noms)


def _ordre(nom: str) -> tuple:
    cle, n = nom[6:].rsplit("_R", 1)
    return cle, int(n)


def _propre(document: dict) -> dict:
    """La règle telle qu'elle s'écrit par l'API : sans identifiant ni dates, que l'indexeur tient lui-même."""
    doc = {k: v for k, v in document.items() if k != "id"}
    meta = doc.get("metadata")
    if isinstance(meta, dict):
        doc["metadata"] = {k: v for k, v in meta.items() if k not in ("date", "modified") and v is not None}
    return doc


def origine(document: dict, cle: str) -> tuple[dict, bool]:
    """(règle sans les marques de Keryx pour ce client, des marques y étaient). Les marques des autres clients
    restent en place."""
    doc = copy.deepcopy(document)
    det = doc.get("detection")
    if not isinstance(det, dict) or not isinstance(det.get("condition"), str) or not isinstance(doc.get("metadata"), dict):
        raise Illisible("La règle lue dans l'indexeur n'a pas la forme attendue (detection, condition, metadata).")
    mien = re.compile(rf"^keryx_{re.escape(cle)}_R[0-9]{{1,9}}$")
    orig, noms = _decomposer(det["condition"])
    siens = [n for n in noms if mien.match(n)]
    if sorted(k for k in det if mien.match(k)) != sorted(siens) or any(n not in det for n in noms):
        raise Illisible("La règle porte des sélections « keryx_ » que sa condition n'emploie pas comme Keryx les écrit : "
                        "elle a été modifiée à la main. La corriger dans Wazuh avant de régénérer.")
    for n in siens:
        del det[n]
    det["condition"] = _composer(orig, [n for n in noms if n not in siens])
    refs = doc["metadata"].get("references")
    refs = [x for x in refs if isinstance(x, str)] if isinstance(refs, list) else []
    gardees, marque = [], bool(siens)
    for x in refs:
        m = _MARQUE.match(x)
        if not m or not m["ref"].startswith(f"{cle}-R"):
            gardees.append(x)
            continue
        marque = True
        if m["niveau"]:
            doc["level"] = m["niveau"]
        elif x.endswith(": desactivation"):
            doc["enabled"] = True
    doc["metadata"]["references"] = gardees
    return doc, marque


def _capture(orig: str, nom: str) -> bool:
    """La condition d'origine engloberait la sélection ajoutée (« of them », « of keryx* », « of * »)."""
    if re.search(r"\bof\s+them\b", orig):
        return True
    return any(nom.startswith(p) for p in re.findall(r"\bof\s+([A-Za-z0-9_]*)\*", orig))


def regle(rule_id: str, lue: dict | None, items: list, *, cle: str, partage: bool, groupe: str | None,
          agents_client: set[str], cles_visibles: set[str] | None = None) -> Resultat:
    """Règle à écrire pour `rule_id`, à partir de ce que l'indexeur en dit et des réglages en service ou à y mettre.

    `lue` : {"id": identifiant Content Manager, "espaces": {espace: document}} ou None si l'indexeur ne la connaît pas ;
    `items` : réglages du client sur cette règle (ref, type, definition), dans l'ordre de leur numéro."""
    res = Resultat(rule_id=rule_id)

    def tout_exclure(modele: str, **params) -> Resultat:
        res.exclus = [(r.ref, message(modele, **params)) for r in items]
        return res

    if not UUID.match(rule_id or ""):
        return tout_exclure("Règle « {regle} » : ce n'est pas un identifiant de règle Wazuh 5 (UUID). Les réglages d'une "
                            "règle Wazuh 4.x sont à refaire sur la règle Wazuh 5 qui la remplace.", regle=(rule_id or "")[:64])
    espaces = (lue or {}).get("espaces") or {}
    if not espaces:
        return tout_exclure("Règle « {regle} » introuvable dans l'indexeur du client.", regle=rule_id)
    res.id = lue.get("id")
    if ESPACE_EN_SERVICE not in espaces:
        if "standard" in espaces:
            return tout_exclure("Règle fournie par Wazuh (espace Standard) : Wazuh 5.0 ne permet ni de la modifier ni de "
                                "la désactiver seule. Pour une exception, choisir « Par Keryx, à l'ingestion ».")
        return tout_exclure("Règle encore en préparation dans Wazuh (espace {espace}) : elle n'est pas en service.",
                            espace=", ".join(sorted(espaces)))
    # [PDIS IV.3.8.g] La règle d'un indexeur partagé peut porter les exceptions d'un autre client (ses agents, ses
    # adresses) : elle n'est montrée qu'à une équipe qui a aussi ce client dans son périmètre.
    autres = {m for m in re.findall(r"keryx_([A-Z0-9]{1,16})_R[0-9]{1,9}", json.dumps(espaces[ESPACE_EN_SERVICE]))} - {cle}
    if cles_visibles is not None and autres - cles_visibles:
        return tout_exclure("Cette règle porte déjà des réglages posés par Keryx pour un autre client de l'indexeur, hors "
                            "de votre périmètre : la règle est à générer par une équipe qui suit les deux clients.")
    try:
        base, marque = origine(espaces[ESPACE_EN_SERVICE], cle)
    except Illisible as exc:
        res.exclus = [(r.ref, exc.message) for r in items]
        return res
    res.titre = str(base["metadata"].get("title") or "")[:300]
    res.actuelle = _propre(espaces[ESPACE_EN_SERVICE])
    doc = copy.deepcopy(base)
    det = doc["detection"]
    orig, noms = _decomposer(det["condition"])
    marques: list[str] = []
    niveau_par = None
    for r in items:
        try:
            if r.type not in TYPES_GENERES:
                raise NonGenerable(A_LA_MAIN)
            d = Definition.model_validate(r.definition or {})
            manque = incomplet(r.type, d)
            if manque:
                raise NonGenerable(manque)
            if r.type == "exception":
                nom = nom_selection(r.ref)
                if _capture(orig, nom):
                    raise NonGenerable("La condition de la règle (« {condition} ») engloberait la sélection ajoutée par "
                                       "Keryx : l'exception est à écrire à la main dans la règle.", condition=orig[:200])
                sel, avert = selection(d, partage=partage, groupe=groupe, agents_client=agents_client)
                det[nom] = sel
                noms.append(nom)
                marques.append(f"Keryx {r.ref} : exception")
                avert.append(message("Les événements écartés ne produisent plus d'alerte de cette règle ; ils restent "
                                     "dans les événements de l'indexeur."))
            else:
                if d.agents or d.ips or d.champs:
                    raise NonGenerable("Une règle Wazuh 5 n'a qu'un niveau et qu'un état : un changement de niveau ou une "
                                       "désactivation limités à des agents, des adresses ou des champs demandent une "
                                       "seconde règle, que Keryx ne génère pas.")
                if partage:
                    raise NonGenerable("Indexeur partagé entre plusieurs clients : le niveau ou l'état de la règle "
                                       "changerait pour tous. Déclarer l'indexeur dédié à ce client dans la Politique.")
                if r.type == "niveau":
                    if base.get("level") not in NIVEAUX:
                        raise NonGenerable("Le niveau actuel de la règle dans Wazuh (« {niveau} ») n'est pas un niveau "
                                           "connu : Keryx ne saurait pas le remettre.", niveau=str(base.get("level"))[:40])
                    if niveau_par:
                        raise NonGenerable("Le réglage {ref} change déjà le niveau de cette règle.", ref=niveau_par)
                    if base.get("level") == d.niveau_cible:
                        raise NonGenerable("La règle est déjà au niveau {niveau} dans Wazuh.", niveau=d.niveau_cible)
                    doc["level"], niveau_par = d.niveau_cible, r.ref
                    marques.append(f"Keryx {r.ref} : niveau, origine {base.get('level')}")
                    avert = [message("Toutes les alertes de cette règle passent du niveau {avant} au niveau {apres}.",
                                     avant=str(base.get("level")), apres=d.niveau_cible)]
                else:
                    if base.get("enabled") is False:
                        raise NonGenerable("La règle est déjà désactivée dans Wazuh.")
                    doc["enabled"] = False
                    marques.append(f"Keryx {r.ref} : desactivation")
                    avert = [message("La règle ne produit plus aucune alerte. Wazuh refuse la mise en service si elle "
                                     "laisse un détecteur sans règle active.")]
            res.inclus.append((r.ref, avert))
        except NonGenerable as exc:
            res.exclus.append((r.ref, exc.message))
    if not res.inclus and not marque:
        return res                                  # rien à écrire, rien à retirer
    det["condition"] = _composer(orig, sorted(set(noms), key=_ordre))
    doc["metadata"]["references"] = [*doc["metadata"]["references"], *marques]
    res.resource, res.retrait = _propre(doc), not res.inclus
    _controle(res.resource, cle)
    return res


def _controle(resource: dict, cle: str) -> None:
    """Défense en profondeur : ce que Keryx ajoute à la règle a la forme prévue et rien d'autre."""
    det = resource["detection"]
    _, noms = _decomposer(det["condition"])
    for nom in (k for k in det if k.startswith(f"keryx_{cle}_R")):
        sel = det[nom]
        if nom not in noms or not isinstance(sel, dict) or not sel:
            raise RuntimeError("sélection Keryx incohérente")            # pragma: no cover - garde
        for k, v in sel.items():
            valeurs = v if isinstance(v, list) else [v]
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_.]*(\|cidr)?$", k) or not valeurs or any(
                    not isinstance(x, str) or not x or _CONTROLE.search(x) for x in valeurs):
                raise RuntimeError("valeur interdite dans une règle générée")   # pragma: no cover - garde
    json.dumps(resource)


def fichier(cle: str, regles: list[Resultat]) -> tuple[str, str]:
    """Fichier du client : une requête par règle à modifier, dans l'ordre des identifiants, et les consignes. Rend
    (contenu, empreinte SHA-256). Le contenu ne dépend que des réglages et des règles d'origine : il est le même avant
    et après la mise en service. Sans règle à écrire, le fichier est vide."""
    ecrites = sorted((r for r in regles if r.resource is not None), key=lambda r: r.id or r.rule_id)
    if not ecrites:
        return "", hashlib.sha256(b"").hexdigest()
    doc = {"format": FORMAT_FICHIER, "client": cle, "fichier": nom_fichier(cle),
           "origine": "Généré par Keryx à partir des réglages validés : ne pas modifier à la main, régénérer depuis Keryx.",
           "consignes": list(CONSIGNES),
           "reglages": [ref for r in ecrites for ref, _ in r.inclus],
           "regles": [{"id": r.id, "identifiant_alertes": r.rule_id, "titre": r.titre,
                       "reglages": [ref for ref, _ in r.inclus], "retrait": r.retrait,
                       "requete": {"methode": "PUT", "chemin": CHEMIN_REGLE.format(id=r.id), "corps": {"resource": r.resource}}}
                      for r in ecrites]}
    contenu = json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    return contenu, hashlib.sha256(contenu.encode()).hexdigest()


# ---------------------------------------------------------------- événements conservés
def _valeur(ev: dict, chemin: str):
    v = ev
    for k in chemin.split("."):
        if not isinstance(v, dict) or k not in v:
            return None
        v = v[k]
    return v


def _textes(v) -> list[str]:
    if v is None or isinstance(v, dict):
        return []
    return [str(x) for x in v if not isinstance(x, (dict, list))] if isinstance(v, list) else [str(v)]


def _dans(valeurs: list[str], reseaux: list[str]) -> bool:
    for x in valeurs:
        try:
            ip = ipaddress.ip_address(x.strip())
        except ValueError:
            continue
        if any(ip in ipaddress.ip_network(n, strict=False) for n in reseaux):
            return True
    return False


def vise(definition: dict, evenement: dict) -> bool:
    """L'événement Wazuh 5 (finding conservé) est-il visé par les conditions de l'exception ? Mêmes règles que la
    sélection générée : un agent parmi la liste, une adresse source parmi les réseaux, tous les champs à l'identique."""
    d = Definition.model_validate(definition or {})
    if not (d.agents or d.ips or d.champs):
        return False
    if d.agents and not set(_textes(_valeur(evenement, CHAMP_AGENT))) & set(d.agents):
        return False
    if d.ips and not _dans(_textes(_valeur(evenement, CHAMP_IP)), d.ips):
        return False
    for c in d.champs:
        valeurs = _textes(_valeur(evenement, c.nom))
        if c.nom in CHAMPS_IP:
            try:
                if not _dans(valeurs, [c.valeur]):
                    return False
            except ValueError:
                return False
        elif c.valeur not in valeurs:
            return False
    return True
