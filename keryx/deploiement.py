"""Fichier de déploiement (ADR-0048, section 7) : topologie et dimensionnement, sans aucun secret.

« keryx deploiement verifier » contrôle le fichier ; « keryx deploiement rendre » en tire, pour une machine, un fichier
Compose qui s'ajoute à ceux du kit. Le fichier décrit, les variables d'environnement appliquent : l'application ne le lit
pas. Il est facultatif. [PDIS IV.3.8.f : description de l'architecture ; IV.5.1.e]
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import tomllib
from dataclasses import dataclass, field

VERSION = 1
ZONES = ("analyse", "echange", "administration", "notification", "mise-a-jour")
ROLES = ("proxy", "api", "worker", "postgres", "antivirus", "objets", "sauvegarde", "portail")
REPLICATIONS = ("aucune", "asynchrone", "synchrone")
ARRET_CONTENEUR_S = 40          # stop_grace_period du kit
MARGE_CONNEXIONS = 15           # migrations, sauvegarde, administration, connexions réservées de PostgreSQL
MARGE_FILS = 24               # par processus : tâches de fond, signes de vie, bibliothèques
MARGE_SYSTEME = 1024            # Mio laissés au système de la machine
MO = {"m": 1, "g": 1024}

# Rôle d'une machine : service du kit, limites écrites dans docker-compose.yml (Mio, processeurs, processus).
SERVICES = {
    "proxy": ("caddy", 256, 1.0, 128),
    "api": ("keryx", 1024, 2.0, 256),
    "worker": ("worker", 1024, 2.0, 256),
    "postgres": ("postgres", 1024, 2.0, 256),
    "antivirus": ("clamav", 3072, 2.0, 256),
    "objets": ("garage", 512, 1.0, 256),
    "sauvegarde": ("sauvegarde", 512, 1.0, 64),
}
OPTIONNELS = ("worker", "antivirus", "objets", "sauvegarde")      # services sous un profil du kit

RESSOURCES = {"memoire": str, "processeurs": float, "processus_max": int}
CONNEXIONS = {"pool": int, "pool_debordement": int}
MACHINE = {"adresse": str, "zone": str, "hote": str, "memoire": str, "processeurs": float, "roles": list}
SCHEMA: dict[str, dict] = {
    "base": {"hotes": list, "port": int, "replication": str, "connexions_max": int},
    "stockage": {"type": str},
    "taches": {"bail_s": int, "arret_s": int},
}
SERVICE_API = {**RESSOURCES, **CONNEXIONS, "processus": int, "fils": int}
LIMITES = {
    "instance": {"ingestion_par_minute": "KERYX_INGEST_INSTANCE_LIMIT"},
    "defaut": {"ingestion_par_minute": "KERYX_INGEST_CLIENT_LIMIT", "analyses_en_attente": "KERYX_LLM_ATTENTE_CLIENT",
               "pieces_mo": "KERYX_PIECES_CLIENT_MAX_MO", "exports_par_minute": "KERYX_EXPORT_USER_LIMIT",
               "lecture_indexeur_s": "KERYX_LECTURE_BUDGET_S"},
    "plafond": {"ingestion_par_minute": "KERYX_INGEST_CLIENT_LIMIT_MAX"},
}

NOM = re.compile(r"[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?")
NOM_DNS = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,200}[A-Za-z0-9])?")
MEMOIRE = re.compile(r"([1-9][0-9]{0,5})([mg])")
MOTS_SECRETS = {"password", "secret", "cle", "key", "token"}
VALEURS_SECRETES = [re.compile(m) for m in (
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----", r"\bkx_[A-Za-z0-9_-]{40,}", r"\b(?:AKIA|ASIA|GK)[0-9A-Z]{16,}\b",
    r"\bgh[pousr]_[A-Za-z0-9]{36,}", r"://[^/\s:@]+:[^/\s@]+@", r"^[A-Za-z0-9_-]{43}=?$")]


class DeploiementInvalide(ValueError):
    def __init__(self, erreurs: list[str]):
        super().__init__("\n".join(erreurs))
        self.erreurs = erreurs


@dataclass
class Machine:
    nom: str
    adresse: str
    zone: str
    hote: str
    roles: list[str]
    memoire: int | None = None
    processeurs: float | None = None


@dataclass
class Deploiement:
    niveau: int
    machines: dict[str, Machine]
    base: dict
    stockage: str
    services: dict[str, dict]
    taches: dict
    limites: dict[str, dict]
    empreinte: str = ""              # du contenu : « État du système » signale deux machines qui n'ont pas le même fichier
    avertissements: list[str] = field(default_factory=list)

    def avec(self, role: str) -> list[Machine]:
        return [m for m in self.machines.values() if role in m.roles]

    def reglage(self, role: str, nom: str):
        """Valeur du fichier, sinon celle du kit."""
        defauts = {"memoire": SERVICES[role][1], "processeurs": SERVICES[role][2], "processus_max": SERVICES[role][3],
                   "processus": 1, "fils": 40, "pool": 5, "pool_debordement": 10}
        return self.services.get(role, {}).get(nom, defauts[nom])


def _secrets(donnees, chemin: str = "") -> list[str]:
    out = []
    if isinstance(donnees, dict):
        for k, v in donnees.items():
            ici = f"{chemin}.{k}" if chemin else k
            if MOTS_SECRETS & set(re.split(r"[_-]", k.lower())):
                out.append(f"{ici} : ce fichier ne contient aucun secret, le mettre dans .env.")
            else:
                out += _secrets(v, ici)
    elif isinstance(donnees, list):
        for v in donnees:
            out += _secrets(v, chemin)
    elif isinstance(donnees, str) and any(m.search(donnees) for m in VALEURS_SECRETES):
        out.append(f"{chemin} : cette valeur ressemble à un secret, le mettre dans .env.")
    return out


def _table(source: dict, attendu: dict, chemin: str, erreurs: list[str]) -> dict:
    """Clés connues et du bon type ; le reste est une erreur (une faute de frappe ne passe pas en silence)."""
    if not isinstance(source, dict):
        erreurs.append(f"{chemin} : une table est attendue.")
        return {}
    out = {}
    for k, v in source.items():
        if k not in attendu:
            erreurs.append(f"{chemin}.{k} : clé inconnue (connues : {', '.join(attendu)}).")
            continue
        type_ = attendu[k]
        if type_ is float and isinstance(v, int) and not isinstance(v, bool):
            v = float(v)
        if not isinstance(v, type_) or isinstance(v, bool):
            noms = {str: "un texte", int: "un nombre entier", float: "un nombre", list: "une liste"}
            erreurs.append(f"{chemin}.{k} : {noms[type_]} est attendu.")
        elif type_ in (int, float) and not (math.isfinite(v) and v >= 0):
            erreurs.append(f"{chemin}.{k} : nombre positif attendu.")
        elif type_ is list and not all(isinstance(x, str) for x in v):
            erreurs.append(f"{chemin}.{k} : une liste de textes est attendue.")
        elif k == "memoire":
            m = MEMOIRE.fullmatch(v)
            if m:
                out[k] = int(m[1]) * MO[m[2]]
            else:
                erreurs.append(f"{chemin}.{k} : écrire 512m ou 2g.")
        else:
            out[k] = v
    return out


def lire(texte: str) -> Deploiement:
    """Lit et contrôle le fichier. Toutes les erreurs sont rendues ensemble (DeploiementInvalide)."""
    try:
        d = tomllib.loads(texte)
    except tomllib.TOMLDecodeError as exc:
        raise DeploiementInvalide([f"Fichier TOML illisible : {exc}"]) from None
    erreurs = _secrets(d)
    if erreurs:
        raise DeploiementInvalide(erreurs)
    if d.get("version") != VERSION:
        raise DeploiementInvalide([f"version : {VERSION} est attendu."])
    for k in d:
        if k not in ("version", "niveau", "machines", "base", "stockage", "services", "taches", "limites"):
            erreurs.append(f"{k} : clé inconnue.")
    niveau = d.get("niveau")
    if niveau not in (1, 2, 3) or isinstance(niveau, bool):
        erreurs.append("niveau : 1, 2 ou 3 est attendu.")

    machines: dict[str, Machine] = {}
    tables = d.get("machines")
    if not isinstance(tables, dict) or not tables:
        erreurs.append("machines : au moins une machine est attendue ([machines.nom]).")
        tables = {}
    for nom, source in tables.items():
        chemin = f"machines.{nom}"
        if not NOM.fullmatch(nom):
            erreurs.append(f"{chemin} : nom en minuscules, chiffres et tirets.")
            continue
        m = _table(source, MACHINE, chemin, erreurs)
        manquants = [k for k in ("adresse", "zone", "hote", "roles") if k not in (source if isinstance(source, dict) else {})]
        if manquants:
            erreurs.append(f"{chemin} : manque {', '.join(manquants)}.")
        if not all(k in m for k in ("adresse", "zone", "hote", "roles")):
            continue
        try:
            if "%" in m["adresse"]:        # zone IPv6 : n'importe quel texte y serait admis
                raise ValueError
            ipaddress.ip_address(m["adresse"])
        except ValueError:
            if not NOM_DNS.fullmatch(m["adresse"]):
                erreurs.append(f"{chemin}.adresse : adresse IP ou nom DNS attendu.")
        if m["zone"] not in ZONES:
            erreurs.append(f"{chemin}.zone : {', '.join(ZONES)}.")
        inconnus = [r for r in m["roles"] if r not in ROLES]
        if inconnus or not m["roles"]:
            erreurs.append(f"{chemin}.roles : {', '.join(ROLES)}.")
        machines[nom] = Machine(nom, m["adresse"], m["zone"], m["hote"], list(dict.fromkeys(m["roles"])),
                                m.get("memoire"), m.get("processeurs"))

    tables = {k: _table(d.get(k, {}), SCHEMA[k], k, erreurs) for k in SCHEMA}
    services = {}
    source = d.get("services", {})
    for k, v in (source.items() if isinstance(source, dict) else ()):
        if k not in SERVICES:
            erreurs.append(f"services.{k} : service inconnu (connus : {', '.join(SERVICES)}).")
            continue
        attendu = SERVICE_API if k == "api" else {**RESSOURCES, **CONNEXIONS} if k == "worker" else RESSOURCES
        services[k] = _table(v, attendu, f"services.{k}", erreurs)
    limites = {}
    source = d.get("limites", {})
    for k, v in (source.items() if isinstance(source, dict) else ()):
        if k not in LIMITES:
            erreurs.append(f"limites.{k} : table inconnue (connues : {', '.join(LIMITES)}).")
            continue
        limites[k] = _table(v, dict.fromkeys(LIMITES[k], int), f"limites.{k}", erreurs)
    if erreurs:
        raise DeploiementInvalide(erreurs)
    dep = Deploiement(niveau, machines, tables["base"], tables["stockage"].get("type", "disque"), services,
                      tables["taches"], limites, hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()[:16])
    erreurs = _coherence(dep)
    if erreurs:
        raise DeploiementInvalide(erreurs)
    return dep


def _coherence(d: Deploiement) -> list[str]:
    e: list[str] = []
    api, bases, workers = d.avec("api"), d.avec("postgres"), d.avec("worker")
    for role in ("proxy", "api", "postgres"):
        if not d.avec(role):
            e.append(f"Aucune machine n'a le rôle {role}.")
    for role in ("proxy", "api", "worker"):
        if d.niveau in (1, 2) and len(d.avec(role)) > 1:
            e.append(f"Rôle {role} sur plusieurs machines : niveau 3 seulement.")
        if d.niveau == 3 and len({m.hote for m in d.avec(role)}) < 2:
            e.append(f"Niveau 3 : le rôle {role} sur deux machines, sur deux hôtes différents.")
    if api != d.avec("proxy"):
        e.append("Les rôles proxy et api vont ensemble, sur chaque machine : le kit ne publie pas l'API sur le réseau.")
    if e:
        return e
    principale = api[0]

    # Base : celle du kit, sur la machine de l'API, ou des serveurs à part (docs/base-externe.md).
    hotes = d.base.get("hotes", [])
    if hotes:
        if sorted(hotes) != sorted(m.nom for m in bases):
            e.append("base.hotes : les machines qui ont le rôle postgres, toutes et elles seules.")
        if any(m in bases for m in api):
            e.append("base.hotes : une base à part ne partage pas la machine de l'API.")
    elif bases != [principale] or len(api) > 1:
        e.append("Base sur une autre machine que l'API : remplir base.hotes (docs/base-externe.md).")
    elif workers and workers != [principale]:
        e.append("Worker sur une autre machine que l'API : il lui faut une base à part (base.hotes).")
    replication = d.base.get("replication", "aucune")
    if replication not in REPLICATIONS:
        e.append(f"base.replication : {', '.join(REPLICATIONS)}.")
    if not 1 <= d.base.get("port", 5432) <= 65535:
        e.append("base.port : port invalide.")
    if d.niveau >= 2:
        if len(bases) < 2 or len({m.hote for m in bases}) < 2:
            e.append(f"Niveau {d.niveau} : deux machines postgres, sur deux hôtes différents.")
        if replication == "aucune":
            e.append(f"Niveau {d.niveau} : base.replication vaut synchrone ou asynchrone.")
    if replication == "synchrone" and len(bases) < 2:
        e.append("base.replication : une réplication demande deux machines postgres.")
    if all(m.hote in {b.hote for b in bases} for m in d.avec("sauvegarde")):
        texte = "Aucune sauvegarde hors des hôtes de la base : elle serait perdue avec eux"
        if d.niveau >= 2:
            e.append(texte + " (rôle sauvegarde sur un autre hôte).")
        else:
            d.avertissements.append(texte + ". Régler KERYX_BACKUP_COPIE vers une autre machine.")

    # Stockage des pièces
    if d.stockage not in ("disque", "objet"):
        e.append("stockage.type : disque ou objet.")
    if d.stockage == "disque" and workers and workers != [principale]:
        e.append("Worker sur une autre machine que l'API : les pièces vont dans un stockage objet (stockage.type).")
    if d.stockage == "disque" and len(api) > 1:
        e.append("Plusieurs API : les pièces vont dans un stockage objet (stockage.type), que toutes les machines voient.")
    objets = d.avec("objets")
    if objets and d.stockage != "objet":
        e.append("Rôle objets sans stockage.type = \"objet\".")
    if len(objets) == 1 and d.niveau == 3:
        e.append("Niveau 3 : un stockage objet à trois machines, ou celui d'un tiers (sans rôle objets).")
    elif len(objets) == 1 and objets[0] is not principale:
        e.append("Garage du kit : sur la machine de l'API. À part, il lui faut trois machines (docs/deploiement-stockage-garage.md).")
    if len(objets) == 2 or (len(objets) > 2 and len({m.hote for m in objets}) < 3):
        e.append("Stockage objet réparti : trois machines sur trois hôtes différents.")
    if len(objets) == 1 and d.niveau == 2:
        d.avertissements.append("Un seul nœud de stockage objet : les pièces ne sont pas redondantes.")

    # Zones
    for m in d.avec("portail"):
        if m.roles != ["portail"] or m.zone != "echange":
            e.append(f"{m.nom} : un portail est seul sur sa machine, en zone echange.")
    for m in {id(x): x for x in api + workers}.values() if d.avec("portail") else ():
        if m.zone != "analyse":
            e.append(f"{m.nom} : avec des portails, la console est en zone analyse.")

    # Dimensionnement
    processus, fils = d.reglage("api", "processus"), d.reglage("api", "fils")
    if not 1 <= processus <= 16:
        e.append("services.api.processus : de 1 à 16.")
    if not 4 <= fils <= 200:
        e.append("services.api.fils : de 4 à 200.")
    besoin = processus * (fils + MARGE_FILS)
    if besoin > d.reglage("api", "processus_max"):
        e.append(f"services.api.processus_max : {besoin} au moins, pour {processus} processus de {fils} fils et leur marge "
                 f"({d.reglage('api', 'processus_max')} admis).")
    par_role = {r: d.reglage(r, "pool") + d.reglage(r, "pool_debordement") for r in ("api", "worker")}
    for r in ("api", "worker"):
        if d.reglage(r, "pool") < 1:
            e.append(f"services.{r}.pool : au moins 1.")
    total = len(api) * processus * par_role["api"] + len(workers) * par_role["worker"] + MARGE_CONNEXIONS
    if total > d.base.get("connexions_max", 100):
        e.append(f"Connexions à la base : {total} au plus (marge de {MARGE_CONNEXIONS} comprise), pour "
                 f"{d.base.get('connexions_max', 100)} admises (base.connexions_max).")
    if fils > par_role["api"]:
        d.avertissements.append(f"API : {fils} fils pour {par_role['api']} connexions par processus ; en pointe, des requêtes "
                                "attendront une connexion.")
    for m in d.machines.values():
        if m.memoire is None:
            continue
        somme = sum(d.reglage(r, "memoire") for r in m.roles if r in SERVICES)
        if somme + MARGE_SYSTEME > m.memoire:
            e.append(f"{m.nom} : {somme} Mio pour les services et {MARGE_SYSTEME} pour le système, sur {m.memoire} Mio.")
    for role in d.services:
        if d.reglage(role, "memoire") < 128 or d.reglage(role, "processeurs") <= 0 or d.reglage(role, "processus_max") < 16:
            e.append(f"services.{role} : au moins 128m de mémoire, un peu de processeur et 16 processus.")

    if not 15 <= d.taches.get("bail_s", 120) <= 3600:
        e.append("taches.bail_s : de 15 à 3600.")
    if not 1 <= d.taches.get("arret_s", 25) < ARRET_CONTENEUR_S:
        e.append(f"taches.arret_s : de 1 à {ARRET_CONTENEUR_S - 1} (le conteneur est arrêté de force à {ARRET_CONTENEUR_S} s).")
    from .config import Settings
    kit = Settings(secret_key="x")
    defaut = d.limites.get("defaut", {}).get("ingestion_par_minute", kit.ingest_client_limit)
    plafond = d.limites.get("plafond", {}).get("ingestion_par_minute", kit.ingest_client_limit_max)
    if plafond < defaut:
        e.append(f"limites.plafond.ingestion_par_minute ({plafond}) : pas sous la valeur par défaut ({defaut}).")
    return e


def variables(d: Deploiement, role: str) -> dict[str, str]:
    """Variables d'environnement rendues pour l'API ou le worker."""
    v = {
        "KERYX_DEPLOIEMENT_EMPREINTE": d.empreinte,
        "KERYX_TACHES": "worker" if d.avec("worker") else "api",
        "KERYX_DB_POOL_SIZE": d.reglage(role, "pool"),
        "KERYX_DB_MAX_OVERFLOW": d.reglage(role, "pool_debordement"),
        "KERYX_RATE_LIMIT_BACKEND": "db",
    }
    if role == "api":
        v |= {"WEB_CONCURRENCY": d.reglage("api", "processus"), "KERYX_API_FILS": d.reglage("api", "fils")}
    for cle, nom in (("bail_s", "KERYX_TACHES_BAIL_S"), ("arret_s", "KERYX_TACHES_ARRET_S")):
        if cle in d.taches:
            v[nom] = d.taches[cle]
    for table, valeurs in d.limites.items():
        v |= {LIMITES[table][k]: x for k, x in valeurs.items()}
    return {k: str(x) for k, x in v.items()}


def en_double(d: Deploiement, noms: list[str]) -> list[str]:
    """Noms réglés à la fois ici et dans .env : deux sources pour une même valeur."""
    return sorted({*variables(d, "api"), *variables(d, "worker")} & {n.strip() for n in noms})


def rendre(d: Deploiement, nom: str) -> str:
    """Fichier Compose de la machine `nom`, à ajouter à ceux du kit."""
    m = d.machines.get(nom)
    if m is None:
        raise DeploiementInvalide([f"Machine inconnue : {nom} (connues : {', '.join(d.machines)})."])
    if not {"api", "worker"} & set(m.roles):
        raise DeploiementInvalide([f"{nom} ({', '.join(m.roles)}) ne reçoit pas ce kit : seules les machines qui ont le rôle api "
                                   "ou worker."])
    externe = bool(d.base.get("hotes"))
    fichiers = (["docker-compose.base-externe.yml"] if externe else []) + ["docker-compose.deploiement.yml"]
    lignes = [f"# Machine {nom}. Écrit par « keryx deploiement rendre » : modifier deploiement.toml, pas ce fichier.",
              f"# Dans .env, à la fin de COMPOSE_FILE : {':'.join(fichiers)}"]
    if externe:
        adresses = [d.machines[h].adresse for h in d.base["hotes"]]
        # Une adresse IPv6 se met entre crochets.
        hotes = ",".join(f"[{a}]" if ":" in a else a for a in adresses)
        lignes.append(f"# Dans .env : KERYX_BASE_HOTES={hotes}:{d.base.get('port', 5432)}")
    lignes += ["", "services:"]
    for role, (service, *_) in SERVICES.items():
        ici = role in m.roles and not (role == "postgres" and externe)
        if role == "postgres" and externe:
            continue                       # docker-compose.base-externe.yml s'en charge
        if role in ("antivirus", "objets", "sauvegarde") and not ici:
            continue                       # COMPOSE_PROFILES décide comme avant : ne pas couper un service sans le dire
        lignes.append(f"  {service}:")
        if not ici:
            lignes.append("    profiles: !override [autre-machine]")
            continue
        if role in OPTIONNELS:
            lignes.append("    profiles: !reset []")
        if role == "worker" and "api" not in m.roles:
            lignes += ["    depends_on: !override", "      migrations:", "        condition: service_completed_successfully"]
        if role in ("api", "worker"):
            lignes.append("    environment:")
            lignes += [f"      {k}: {json.dumps(v)}" for k, v in {"KERYX_MACHINE": nom, **variables(d, role)}.items()]
        memoire = d.reglage(role, "memoire")
        lignes += [f"    mem_limit: {memoire}m", f"    memswap_limit: {memoire}m",
                   f"    cpus: {d.reglage(role, 'processeurs')}", f"    pids_limit: {d.reglage(role, 'processus_max')}"]
    return "\n".join(lignes) + "\n"
