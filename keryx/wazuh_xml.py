"""Générateur des règles Wazuh 4.x à partir des réglages des règles de détection (ADR-0040, lot 5).

Le réglage est décrit sans format (keryx/reglages.py) ; ce module le traduit en règle fille Wazuh 4.x, à déposer à la
main dans le fichier du client (`keryx_<CLE>.xml`). La règle est construite par ElementTree à partir des valeurs typées
du réglage, jamais par concaténation de texte libre ; chaque valeur comparée est échappée octet par octet (`\\xHH`)
dans une expression PCRE2 ancrée, si bien qu'aucun caractère spécial de XML ou d'expression régulière n'y figure.

Vérifié sur un manager Wazuh 4.14.10 (wazuh-analysisd -t et wazuh-logtest, 22/12/2026, voir l'ADR-0040) :
- l'agent se vise par `<location>` : pour un événement d'agent, Wazuh compare « (nom) adresse->chemin » ;
  `<field name="agent.name">` est accepté mais ne correspond jamais ;
- plusieurs `<srcip>` se combinent en « ou », des options différentes en « et » ; `<srcip>` accepte un réseau CIDR ;
- les champs statiques (srcip, srcuser, dstuser, url…) sont refusés dans `<field>` : chacun a son option ;
  `<user>` compare dstuser, ou srcuser à défaut ;
- PCRE2 sans mode UTF : `\\xHH` compare un octet, `\\x{…}` ne correspond pas à un caractère accentué ;
- Wazuh ne décode pas les entités XML (`&amp;` reste tel quel) : aucun caractère à échapper n'est produit ;
- une règle fille de niveau 0 retire aussi l'événement des corrélations de la règle mère (5763, force brute SSH,
  ne se déclenche plus pour les événements écartés).

[PDIS IV.2.1.i, m, n : règles mises en œuvre par client et historique ; IV.3.8.g : cloisonnement] Sur un manager
partagé entre plusieurs clients (cas par défaut), chaque règle est limitée aux agents connus du client et la
désactivation est refusée : la syntaxe 4.x n'a pas de condition sur le groupe d'agents.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .reglages import PLAGE_WAZUH as PLAGE
from .reglages import Definition, incomplet
from .severity import criticite_initiale

FORMAT = "wazuh4_xml"
STATUTS_FICHIER = ("valide", "deploye", "verifie")   # réglages à mettre en service ou en service
TYPES_GENERES = ("exception", "niveau", "desactivation")
# Échelle de Wazuh 5 vers Wazuh 4.x : bas de chaque tranche de la correspondance officielle (docs/memo-wazuh5.md).
NIVEAUX_4X = {"informational": 1, "low": 4, "medium": 7, "high": 10, "critical": 14}
# Champs statiques de Wazuh 4.x (refusés dans <field>) et l'option qui les compare. srcuser et dstuser n'ont pas
# d'option propre : <user> compare dstuser, ou srcuser quand l'événement n'a pas de dstuser.
STATIQUES = {"srcip": "srcip", "dstip": "dstip", "srcport": "srcport", "dstport": "dstport", "protocol": "protocol",
             "action": "action", "id": "id", "url": "url", "data": "data", "extra_data": "extra_data",
             "status": "status", "system_name": "system_name", "srcgeoip": "srcgeoip", "dstgeoip": "dstgeoip",
             "srcuser": "user", "dstuser": "user", "user": "user"}
AGENTS_MAX = 200                  # agents du parc ajoutés d'office sur un manager partagé
_NUMERIQUE = re.compile(r"^[0-9]{1,6}$")
_INTERDIT = re.compile(r"[<>&\"'\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DESCRIPTION_SURE = re.compile(r"^[^<>&\"'\x00-\x1f\x7f]{1,250}$")
_GROUPE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

CORRELATION = ("Les événements écartés ne comptent plus dans les corrélations de la règle {regle} ni des règles qui en "
               "dépendent (une détection de force brute, par exemple) : vérifié sur Wazuh 4.14.10.")


def message(modele: str, **params) -> dict:
    """Message pour l'équipe : texte en français, et modèle avec ses paramètres pour la traduction de l'interface."""
    return {"texte": modele.format(**params), "modele": modele, "params": {k: str(v) for k, v in params.items()}}

A_LA_MAIN = "Une nouvelle règle s'écrit à la main : Keryx ne génère pas de règle à partir d'une description."


class NonGenerable(ValueError):
    """Le réglage ne se traduit pas en règle Wazuh 4.x (message pour l'équipe)."""

    def __init__(self, modele: str, **params):
        self.message = message(modele, **params)
        super().__init__(self.message["texte"])


@dataclass
class Regle:
    element: ET.Element
    niveau: int
    avertissements: list[dict] = field(default_factory=list)   # messages (texte, modele, params)

    def xml(self) -> str:
        e = _copie(self.element)
        ET.indent(e, "  ")
        return ET.tostring(e, encoding="unicode")


def _copie(e: ET.Element) -> ET.Element:
    return ET.fromstring(ET.tostring(e, encoding="unicode"))


def octets(valeur: str) -> str:
    """Valeur comparée littéralement en PCRE2 : lettres et chiffres ASCII gardés, tout autre octet en \\xHH."""
    return "".join(c if c.isascii() and c.isalnum() else "".join(f"\\x{b:02x}" for b in c.encode()) for c in valeur)


def exacte(valeur: str) -> str:
    return f"^{octets(valeur)}$"


def motif_agents(noms: list[str]) -> str:
    """Début de `location` d'un événement venu de l'un de ces agents : « (nom) ». Noms uniques par manager."""
    return "^\\((?:" + "|".join(octets(n) for n in sorted(noms)) + ")\\) "


def version_majeure(version: str | None) -> int | None:
    m = re.match(r"^v?(\d+)\.", (version or "").strip())
    return int(m.group(1)) if m else None


def regle(r, *, numero: int, partage: bool, agents_client: set[str], description: str | None = None,
          groupes: list[str] | None = None) -> Regle:
    """Règle fille Wazuh 4.x d'un réglage. Lève NonGenerable avec la raison quand ce n'est pas possible.

    `r` : réglage (type, rule_id, ref, definition) ; `agents_client` : agents connus du client (parc et tickets) ;
    `description`, `groupes` : ceux de la règle d'origine vus dans les alertes (repris sur un changement de niveau)."""
    if r.type not in TYPES_GENERES:
        raise NonGenerable(A_LA_MAIN)
    rid = r.rule_id or ""
    if not _NUMERIQUE.match(rid) or not 1 <= int(rid) <= 999999:
        raise NonGenerable("Règle « {regle} » : ce n'est pas un identifiant de règle Wazuh 4.x (1 à 999999).", regle=rid[:64])
    if not PLAGE[0] <= numero <= PLAGE[1]:
        raise NonGenerable("Numéro de règle hors de la plage réservée à Keryx.")
    d = Definition.model_validate(r.definition or {})
    manque = incomplet(r.type, d)
    if manque:
        raise NonGenerable(manque)          # message fixe de reglages.incomplet
    avert: list[dict] = []
    if r.type == "desactivation" and partage:
        raise NonGenerable("Manager partagé entre plusieurs clients : une désactivation éteindrait la règle pour tous. "
                           "Déclarer le manager dédié à ce client dans la Politique, ou viser ses agents par une exception.")
    agents = list(d.agents)
    if partage:
        inconnus = [a for a in agents if a not in agents_client]
        if inconnus:
            raise NonGenerable("Manager partagé : agents inconnus de ce client ({agents}). Sur un manager partagé, ce nom "
                               "pourrait désigner l'agent d'un autre client.", agents=", ".join(inconnus[:10]))
        if not agents:
            if not agents_client:
                raise NonGenerable("Manager partagé et aucun agent connu pour ce client : préciser les agents visés.")
            if len(agents_client) > AGENTS_MAX:
                raise NonGenerable("Manager partagé et plus de {n} agents connus pour ce client : préciser les "
                                   "agents visés.", n=AGENTS_MAX)
            agents = sorted(agents_client)
            avert.append(message("Manager partagé : la règle est limitée aux agents connus de ce client ({n}, parc Wazuh "
                                 "et tickets). Un agent ajouté ensuite n'est pas couvert : régénérer le fichier.", n=len(agents)))
    niveau = NIVEAUX_4X[d.niveau_cible] if r.type == "niveau" else 0
    e = ET.Element("rule", {"id": str(numero), "level": str(niveau)})
    ET.SubElement(e, "if_sid").text = rid
    if agents:
        ET.SubElement(e, "location", {"type": "pcre2"}).text = motif_agents(agents)
        avert.append(message("Agents visés par leur nom dans « location » : les journaux du manager lui-même (agent 000) "
                             "n'en portent pas et ne sont pas visés."))
    for ip in d.ips:
        ET.SubElement(e, "srcip").text = ip
    options_vues: set[str] = {"srcip"} if d.ips else set()
    for c in d.champs:
        if not c.nom.startswith("data.") or len(c.nom) <= 5:
            raise NonGenerable("Champ « {champ} » : seuls les champs décodés de l'alerte (data.…) se comparent dans une "
                               "règle Wazuh 4.x ; pour viser un agent, utiliser la liste des agents.", champ=c.nom)
        nom = c.nom[5:]
        option = STATIQUES.get(nom)
        if option is None:
            ET.SubElement(e, "field", {"name": nom, "type": "pcre2"}).text = exacte(c.valeur)
            continue
        if option in options_vues:
            raise NonGenerable("Deux conditions passent par l'option <{option}> : Wazuh 4.x les combinerait en « ou ». "
                               "Garder une seule condition de ce genre.", option=option)
        options_vues.add(option)
        if option in ("srcip", "dstip"):
            try:
                ET.SubElement(e, option).text = str(ipaddress.ip_network(c.valeur.strip(), strict=False))
            except ValueError as exc:
                raise NonGenerable("Champ « {champ} » : adresse ou réseau IP attendu.", champ=c.nom) from exc
        else:
            ET.SubElement(e, option, {"type": "pcre2"}).text = exacte(c.valeur)
            if option == "user" and nom != "user":
                avert.append(message("« {champ} » est comparé par <user> : Wazuh 4.x y lit dstuser, ou srcuser quand "
                                     "l'événement n'a pas de dstuser.", champ=c.nom))
    ref = r.ref
    if r.type == "niveau":
        orig = f" ({description})" if description and _DESCRIPTION_SURE.match(description) else ""
        texte = f"Keryx {ref} : règle {rid} au niveau {niveau}{orig}"
        crit = criticite_initiale(niveau)
        if crit:
            avert.append(message("L'alerte portera le numéro {numero} (règle Keryx) au lieu de {regle}, au niveau {niveau} : "
                                 "ticket de criticité {criticite} dans Keryx.", numero=numero, regle=rid, niveau=niveau,
                                 criticite=crit))
        else:
            avert.append(message("L'alerte portera le numéro {numero} (règle Keryx) au lieu de {regle}, au niveau {niveau} : "
                                 "pas de ticket dans Keryx.", numero=numero, regle=rid, niveau=niveau))
    elif r.type == "desactivation":
        texte = f"Keryx {ref} : règle {rid} désactivée"
        avert.append(message(CORRELATION, regle=rid))
    else:
        texte = f"Keryx {ref} : exception à la règle {rid}"
        avert.append(message(CORRELATION, regle=rid))
    ET.SubElement(e, "description").text = texte[:300]
    reprises = [g for g in (groupes or []) if _GROUPE.match(g)] if r.type == "niveau" else []
    ET.SubElement(e, "group").text = ",".join([*reprises, f"keryx_{r.type}"]) + ","
    _controle(e)
    return Regle(e, niveau, avert)


def _controle(e: ET.Element) -> None:
    """Défense en profondeur : aucun caractère que Wazuh lirait mal (entité XML non décodée, contrôle)."""
    for x in e.iter():
        for v in [x.text or "", *x.attrib.values()]:
            if _INTERDIT.search(v):
                raise RuntimeError("caractère interdit dans une règle générée")   # pragma: no cover - garde


def nom_fichier(cle: str) -> str:
    return f"keryx_{cle}.xml"


def fichier(cle: str, regles: list[tuple[str, Regle]]) -> tuple[str, str]:
    """Fichier du client : en-tête, puis un groupe `keryx,keryx_<CLE>,` avec les règles (niveau 0 d'abord, pour
    qu'une exception l'emporte sur un changement de niveau de la même règle). Rend (contenu, empreinte SHA-256).
    Le contenu ne dépend que des réglages : même empreinte tant qu'ils ne changent pas.

    Sans règle, le fichier est vide : Wazuh refuse un groupe sans règle et un fichier fait d'un seul commentaire
    (vérifié sur 4.14.10) ; déposé, le fichier vide retire les règles Keryx du manager."""
    ordre = sorted(regles, key=lambda x: (x[1].niveau != 0, int(x[1].element.get("id"))))
    if not ordre:
        return "", hashlib.sha256(b"").hexdigest()
    groupe = ET.Element("group", {"name": f"keryx,keryx_{cle},"})
    for ref, rg in ordre:
        groupe.append(ET.Comment(f" {ref} "))
        groupe.append(_copie(rg.element))
    ET.indent(groupe, "  ")
    refs = ", ".join(ref for ref, _ in ordre)
    entete = ("<!--\n"
              f"  Keryx : règles de détection du client {cle} pour Wazuh 4.x ({nom_fichier(cle)}).\n"
              "  Généré par Keryx à partir des réglages validés : ne pas modifier à la main, régénérer depuis Keryx.\n"
              "  Dépôt : /var/ossec/etc/rules/, propriétaire wazuh:wazuh, droits 660 ; contrôle :\n"
              "  /var/ossec/bin/wazuh-analysisd -t ; puis redémarrage du manager.\n"
              f"  Réglages : {refs}.\n"
              "-->\n")
    contenu = entete + ET.tostring(groupe, encoding="unicode") + "\n"
    return contenu, hashlib.sha256(contenu.encode()).hexdigest()
