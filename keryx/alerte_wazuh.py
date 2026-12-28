"""Normalisation des alertes Wazuh : une alerte 4.x ou un finding 5.x devient une structure interne unique (ADR-0047).

[PDIS IV.2.1.w contenu minimal du ticket ; IV.2.1.aa contexte rattaché : l'alerte brute reste conservée telle quelle]
Le format de l'alerte fait foi : une alerte 4.x porte `rule.id` et un niveau numérique, un finding 5.x porte
`wazuh.rule.id` et un niveau en mots. L'ingestion, MITRE, les éléments relevés, l'astreinte et l'analyse par le modèle
ne lisent plus l'alerte qu'à travers ce module. L'alerte est une donnée non fiable : chaque champ est typé et borné.

Forme d'un finding, relevée le 23/12/2026 sur un indexeur `wazuh/wazuh-indexer:5.0.0` (index
`wazuh-findings-v5-*`) : le document reprend l'événement d'origine (`@timestamp`, `event.original`, `message`,
`source.*`, `user.*`…) et y ajoute `wazuh.rule` (`id`, `level`, `title`, `tags`, `status`, `mitre`, `compliance`),
`wazuh.agent` (`id`, `name`, `groups`, `host.ip`), `wazuh.cluster` (`name`, `node`), `wazuh.integration` (`name`,
`category`), `wazuh.space.name`, `event.doc_id` et `event.index` (l'événement d'origine). Il n'a pas de champ
d'identifiant : son identifiant est le `_id` du document. Keryx conserve le résultat de recherche tel qu'il l'a lu
(`_index`, `_id`, `_source`) ; un finding reçu sans cette enveloppe est accepté aussi.
"""
from __future__ import annotations

from dataclasses import dataclass, field

FORMAT_4, FORMAT_5 = "4", "5"
# Niveaux d'une règle Wazuh 5, du plus bas au plus haut, et niveau 4.x équivalent : le bas de chaque tranche de la
# correspondance officielle (docs/memo-wazuh5.md), qui sert aux tris et aux exports communs aux deux versions.
NIVEAUX_5 = ("informational", "low", "medium", "high", "critical")
EQUIVALENT_5 = {"informational": 1, "low": 4, "medium": 7, "high": 10, "critical": 14}
COMPLIANCE_KEYS = ("pci_dss", "gdpr", "hipaa", "nist_800_53", "tsc", "gpg13")
USEFUL_DATA_KEYS = ("srcip", "srcport", "dstip", "dstport", "srcuser", "dstuser", "protocol", "url", "status")
# Champs du Wazuh Common Schema montrés dans le corps d'un ticket Wazuh 5 (équivalents des data.* utiles en 4.x).
CHAMPS_UTILES_5 = ("source.ip", "source.port", "destination.ip", "destination.port", "user.name", "user.target.name",
                   "network.protocol", "url.original", "event.action", "event.outcome", "process.name", "file.path")
GROUPE_BATTEMENT = "keryx_battement"
CONFORMITE_MAX = 60        # étiquettes de conformité gardées d'un finding


class AlertRejected(ValueError):
    pass


# ---------------------------------------------------------------- lecture défensive
# Caractères de contrôle retirés de toute valeur lue dans l'alerte (sauf tabulation et fins de ligne) : PostgreSQL
# refuse le caractère nul dans un texte, et une alerte qui le contient ferait échouer l'ingestion, donc perdre le
# ticket (trouvé par fuzz/fuzz_alerte_wazuh.py). L'alerte brute conservée garde l'original, échappé par JSON.
# Sont aussi retirés : les contrôles C1, les caractères qui inversent ou isolent le sens d'écriture (un titre pourrait
# s'afficher autrement qu'il ne se lit, à la manière de « Trojan Source ») et les demi-codets isolés (`\ud800`, accepté
# par JSON mais ni encodable en UTF-8 ni enregistrable).
_CONTROLES = dict.fromkeys([*range(0, 9), 11, 12, *range(14, 32), *range(0x7F, 0xA0), *range(0x202A, 0x202F),
                            *range(0x2066, 0x206A), *range(0xD800, 0xE000)])
_UNE_LIGNE = {9: " ", 10: " ", 13: " "}
_PROFONDEUR_MAX = 32


def _sans_controle(v, profondeur: int = 0):
    """Valeurs nettoyées ; les clés ne le sont pas (deux clés pourraient sinon fusionner, « src\x00ip » écrasant
    « srcip ») : une clé abîmée ne correspond simplement à aucun champ lu par Keryx."""
    if isinstance(v, str):
        return v.translate(_CONTROLES)
    if profondeur >= _PROFONDEUR_MAX:
        return None  # au-delà, rien n'est lu par Keryx (l'original reste dans l'alerte brute)
    if isinstance(v, dict):
        return {k: _sans_controle(x, profondeur + 1) for k, x in v.items()}
    if isinstance(v, list):
        return [_sans_controle(x, profondeur + 1) for x in v]
    return v


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _str(v, limit: int, lignes: bool = False) -> str:
    """Texte d'un champ, borné ; sur une seule ligne sauf demande (journal brut)."""
    if v is None or isinstance(v, (dict, list)):
        return ""
    texte = str(v).translate(_CONTROLES)
    return (texte if lignes else texte.translate(_UNE_LIGNE))[:limit]


def _str_list(v, limit_items: int = 50, limit_len: int = 120) -> list[str]:
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, list):
        return []
    return [_str(x, limit_len) for x in v[:limit_items] if not isinstance(x, (dict, list))]


def valeur(document: dict, chemin: str):
    """Valeur d'un champ désigné par son chemin pointé (`source.ip`), ou None."""
    v = document
    for k in chemin.split("."):
        if not isinstance(v, dict) or k not in v:
            return None
        v = v[k]
    return v


# ---------------------------------------------------------------- reconnaissance du format
def corps(alerte) -> dict:
    """Le document de l'alerte, sans l'enveloppe d'un résultat de recherche de l'indexeur (`_source`)."""
    if isinstance(alerte, dict) and isinstance(alerte.get("_source"), dict) and isinstance(alerte["_source"].get("wazuh"), dict):
        return alerte["_source"]
    return alerte if isinstance(alerte, dict) else {}


def format_de(alerte) -> str:
    """« 5 » pour un finding (bloc `wazuh.rule`), « 4 » sinon. Un finding peut porter aussi un `rule.id` de premier
    niveau (celui de l'événement d'origine, par exemple une règle Defender) : `wazuh.rule` est donc regardé d'abord."""
    w = corps(alerte).get("wazuh")
    return FORMAT_5 if isinstance(w, dict) and isinstance(w.get("rule"), dict) else FORMAT_4


# ---------------------------------------------------------------- structure interne
@dataclass
class Alerte:
    format: str                      # « 4 » ou « 5 »
    corps: dict                      # document de l'alerte, valeurs nettoyées, sans enveloppe
    wazuh_id: str | None = None      # identifiant de dédoublonnage : champ id (4.x), _id du document (finding)
    origine: str | None = None       # 4.x : manager qui a écrit l'alerte ; son champ id n'est unique que chez lui
    rule_id: str = ""
    description: str = "Alerte Wazuh"
    niveau: int | None = None        # 4.x : rule.level ; 5 : équivalent de la correspondance officielle
    niveau_origine: str = ""         # tel que Wazuh l'a écrit : « 10 », « high »
    groupes: list[str] = field(default_factory=list)
    mitre: dict = field(default_factory=dict)          # forme du rule.mitre 4.x : id, technique, tactic
    classification: list[str] = field(default_factory=list)
    agent_id: str = ""
    agent_name: str = ""
    agent_ip: str = ""
    horodatage: str = ""
    emplacement: str = ""
    decodeur: str = ""
    journal: str = ""                # journal brut de l'événement
    donnees: list[tuple[str, str]] = field(default_factory=list)   # champs utiles, pour le corps du ticket
    collecteur: str | None = None
    source_battement: str | None = None    # manager ou agent qui a émis un battement (4.x)
    version_regle: str | None = None
    importance_label: str | None = None    # label d'agent « importance » (4.x seulement, ADR-0003)
    battement: bool = False          # battement de cœur de la chaîne (ADR-0032) : jamais de ticket
    espace: str | None = None        # Wazuh 5 : standard, custom

    def regle_mitre(self) -> dict:
        """Ce que lit l'enrichissement MITRE (keryx/mitre.py) : identifiant, groupes et techniques de la règle."""
        return {"id": self.rule_id, "groups": self.groupes, "mitre": self.mitre}


def lire(alerte) -> Alerte:
    """Traduit une alerte 4.x ou un finding 5.x. Lève AlertRejected si elle n'a pas la forme attendue."""
    if not isinstance(alerte, dict):
        raise AlertRejected("Le corps doit être un objet JSON.")
    if format_de(alerte) == FORMAT_5:
        return _lire_5(alerte)
    return _lire_4(alerte)


def origine_4(c: dict) -> str | None:
    """Manager qui a écrit une alerte 4.x (ADR-0049) : son nom et, dans un cluster, le cluster et le nœud. Le champ
    `id` d'une alerte (« 1703012345.123456 ») n'est unique que dans le fichier d'alertes d'un manager : deux managers
    d'un même client peuvent écrire le même. L'origine le complète pour le dédoublonnage. Elle est lue dans des champs
    que l'envoi par le manager et le document de l'indexeur portent à l'identique. None : alerte sans nom de manager."""
    manager, cluster = _str(_dict(c.get("manager")).get("name"), 100), _dict(c.get("cluster"))
    grappe, noeud = _str(cluster.get("name"), 60), _str(cluster.get("node"), 60)
    if not (manager or grappe or noeud):
        return None
    return f"manager={manager};cluster={grappe};noeud={noeud}"


def cle_4(c) -> tuple[str | None, str | None]:
    """(identifiant, origine) d'une alerte 4.x, tels que l'ingestion les retient pour le dédoublonnage."""
    if not isinstance(c, dict):
        return None, None
    return _str(c.get("id"), 64) or None, origine_4(c)


def _lire_4(alerte: dict) -> Alerte:
    c = _sans_controle(alerte)
    rule = c.get("rule")
    if not isinstance(rule, dict) or "id" not in rule or "level" not in rule:
        raise AlertRejected("Alerte invalide : bloc rule.id / rule.level absent.")
    agent, data = _dict(c.get("agent")), _dict(c.get("data"))
    manager = _dict(c.get("manager"))
    groupes_bruts = rule.get("groups")
    a = Alerte(
        format=FORMAT_4, corps=c, wazuh_id=_str(c.get("id"), 64) or None, origine=origine_4(c), rule_id=_str(rule.get("id"), 64),
        description=_str(rule.get("description"), 500) or "Alerte Wazuh", niveau_origine=_str(rule.get("level"), 16),
        groupes=_str_list(rule.get("groups")), mitre=_dict(rule.get("mitre")),
        agent_id=_str(agent.get("id"), 32), agent_name=_str(agent.get("name"), 200), agent_ip=_str(agent.get("ip"), 64),
        horodatage=_str(c.get("timestamp"), 40), emplacement=_str(c.get("location"), 300),
        decodeur=_str(_dict(c.get("decoder")).get("name"), 100), journal=_str(c.get("full_log"), 20_000, lignes=True),
        donnees=[(f"data.{k}", _str(data[k], 500)) for k in USEFUL_DATA_KEYS if k in data],
        collecteur=_str(manager.get("name"), 200) or None, version_regle=_str(rule.get("version"), 120) or None,
        source_battement=str(manager.get("name") or agent.get("name") or "")[:200] or None,
        battement=isinstance(groupes_bruts, list) and GROUPE_BATTEMENT in groupes_bruts,
    )
    a.classification = [f"group:{g}" for g in a.groupes]
    for key in COMPLIANCE_KEYS:
        a.classification += [f"{key}:{v}" for v in _str_list(rule.get(key))]
    labels = agent.get("labels") or c.get("labels") or {}
    if isinstance(labels, dict):
        a.importance_label = str(labels.get("importance", "")).strip().lower() or None
    if a.battement:
        return a          # reconnu avant tout contrôle du niveau : un battement ne fait jamais de ticket
    try:
        a.niveau = int(rule["level"])
    except (TypeError, ValueError, OverflowError) as exc:
        raise AlertRejected("rule.level doit être un entier.") from exc
    if not 0 <= a.niveau <= 16:
        raise AlertRejected("rule.level doit être compris entre 0 et 16.")
    return a


def _mitre_5(m: dict) -> dict:
    """`wazuh.rule.mitre` (technique, subtechnique et tactic, chacun avec `id` et `name`) ramené à la forme 4.x :
    identifiants et noms de même rang, techniques puis sous-techniques, et noms des tactiques."""
    ids, noms = [], []
    for bloc in ("technique", "subtechnique"):
        b = _dict(m.get(bloc))
        i, n = _str_list(b.get("id"), 20, 16), _str_list(b.get("name"), 20, 200)
        ids += i
        noms += (n + [""] * len(i))[:len(i)]
    return {"id": ids, "technique": noms, "tactic": _str_list(_dict(m.get("tactic")).get("name"), 20, 200)}


def _lire_5(alerte: dict) -> Alerte:
    enveloppe = alerte if corps(alerte) is not alerte else {}
    c = _sans_controle(corps(alerte))
    w = _dict(c.get("wazuh"))
    rule, agent, cluster = _dict(w.get("rule")), _dict(w.get("agent")), _dict(w.get("cluster"))
    integration, evenement = _dict(w.get("integration")), _dict(c.get("event"))
    rule_id = _str(rule.get("id"), 64)
    if not rule_id:
        raise AlertRejected("Alerte invalide : wazuh.rule.id absent.")
    niveau = _str(rule.get("level"), 16).strip().lower()
    if niveau not in EQUIVALENT_5:
        raise AlertRejected("wazuh.rule.level doit valoir informational, low, medium, high ou critical.")
    etiquettes = _str_list(rule.get("tags"))
    # Groupes : l'intégration, puis les étiquettes de la règle qui ne sont ni son niveau ni une référence ATT&CK
    # (ces dernières sont reprises, en clair, dans wazuh.rule.mitre).
    groupes = list(dict.fromkeys(g for g in [_str(integration.get("name"), 120), *etiquettes]
                                 if g and g not in EQUIVALENT_5 and not g.startswith("attack.")))
    ips = _dict(agent.get("host")).get("ip")
    noeud, grappe = _str(cluster.get("node"), 100), _str(cluster.get("name"), 99)
    a = Alerte(
        format=FORMAT_5, corps=c, wazuh_id=_str(enveloppe.get("_id"), 64) or None, rule_id=rule_id,
        description=_str(rule.get("title"), 500) or "Alerte Wazuh", niveau=EQUIVALENT_5[niveau], niveau_origine=niveau,
        groupes=groupes, mitre=_mitre_5(_dict(rule.get("mitre"))),
        agent_id=_str(agent.get("id"), 32), agent_name=_str(agent.get("name"), 200),
        agent_ip=(_str_list(ips, 1, 64) or [""])[0],
        horodatage=horodatage_iso(_str(c.get("@timestamp"), 40)),
        emplacement=_str(_dict(w.get("protocol")).get("location"), 300), decodeur=_str(integration.get("name"), 100),
        journal=_str(evenement.get("original"), 20_000, lignes=True) or _str(c.get("message"), 20_000, lignes=True),
        collecteur="/".join(x for x in (grappe, noeud) if x) or None,
        espace=_str(_dict(w.get("space")).get("name"), 16) or None,
    )
    for chemin in CHAMPS_UTILES_5:
        v = valeur(c, chemin)
        if v is not None and not isinstance(v, (dict, list)):
            a.donnees.append((chemin, _str(v, 500)))
    a.classification = [f"group:{g}" for g in groupes]
    for cle, valeurs in list(_dict(rule.get("compliance")).items())[:20]:
        a.classification += [f"{_str(cle, 40)}:{v}" for v in _str_list(valeurs, 20)]
    a.classification = a.classification[:len(groupes) + CONFORMITE_MAX]
    return a


# Adresse source et compte montrés en tête de la fiche (ADR-0051) : premier champ rempli, dans cet ordre.
SOURCE_4 = ("data.srcip", "data.src_ip", "data.win.eventdata.ipAddress", "data.aws.sourceIPAddress", "srcip")
COMPTE_4 = ("data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName", "data.win.eventdata.user", "dstuser", "srcuser")
SOURCE_5 = ("source.ip",)
COMPTE_5 = ("user.target.name", "destination.user.name", "user.name", "source.user.name")


def faits(alerte) -> dict | None:
    """Faits de l'alerte montrés sur la fiche : source, compte, emplacement et journal brut. Texte pur, borné.
    None : alerte illisible."""
    try:
        a = lire(alerte)
    except AlertRejected:
        return None

    def premier(chemins: tuple[str, ...]) -> str | None:
        for chemin in chemins:
            v = valeur(a.corps, chemin)
            if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip() not in ("", "-"):
                return _str(v, 255)
        return None
    cinq = a.format == FORMAT_5
    return {"source": premier(SOURCE_5 if cinq else SOURCE_4), "compte": premier(COMPTE_5 if cinq else COMPTE_4),
            "emplacement": a.emplacement or None, "journal": a.journal or None}


def horodatage_iso(texte: str) -> str:
    """Un `@timestamp` de Wazuh 5 peut porter des nanosecondes : ramené à la microseconde, que Python sait lire."""
    if "." not in texte:
        return texte
    tete, _, reste = texte.partition(".")
    chiffres = len(reste) - len(reste.lstrip("0123456789"))
    return f"{tete}.{reste[:6]}{reste[chiffres:]}" if chiffres > 6 else texte


def compacte_5(alerte: dict) -> dict:
    """Finding réduit à ce qui sert à une analyse de premier niveau (modèle local, ADR-0039) : sans l'enveloppe, sans
    les listes de conformité ni les blocs techniques du schéma."""
    c = dict(corps(alerte))
    w = dict(_dict(c.get("wazuh")))
    w.pop("schema", None)
    if isinstance(w.get("rule"), dict):
        w["rule"] = {k: v for k, v in w["rule"].items() if k != "compliance"}
    if isinstance(w.get("agent"), dict):
        w["agent"] = {k: v for k, v in w["agent"].items() if k in ("id", "name", "groups")}
    c["wazuh"] = w
    if isinstance(c.get("event"), dict):
        c["event"] = {k: v for k, v in c["event"].items() if k not in ("index", "doc_id")}
    return c
