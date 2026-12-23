"""Lecture et envoi des règles Wazuh 5 d'un client par l'indexeur (ADR-0040, complément du 23/12/2026).

En Wazuh 5, les règles vivent dans l'indexeur : Keryx les lit dans l'index `wazuh-threatintel-rules` avec le compte de
lecture du client (ADR-0021) et, pour l'envoi, les écrit par l'API Content Manager avec le compte d'écriture des règles
(même compte, mêmes garde-fous que l'envoi 4.x : indexeur dédié au client, accord écrit, décision d'un manager). Le
connecteur est celui de l'indexeur (wazuh_context._connect, sortie commune de sortie_http) : adresse contrôlée, TLS
vérifié, aucune redirection suivie, réponse bornée.

Vérifié contre un indexeur Wazuh 5.0.0 (image `wazuh/wazuh-indexer:5.0.0`, 23/12/2026) :
- un document de règle porte `document` (la règle, avec `document.id`), `space.name` (standard, draft, test, custom) et
  `hash.sha256`, égal d'un espace à l'autre quand le contenu est le même ;
- `PUT /_plugins/_content_manager/rules/{id}` (corps `{"resource": règle}`) modifie la règle dans l'espace Draft
  et répond 400 pour une règle de l'espace Standard ;
- `POST /_plugins/_content_manager/promote` (`space` : draft ou test) exige dans `changes` les six listes (policy,
  integrations, kvdbs, decoders, filters, rules) ; avec les seules règles de Keryx sous `rules`, seules ces règles
  passent à l'espace suivant : l'espace Custom (en service) garde l'ancienne version tant que Test n'est pas promu ;
- `POST /_plugins/_content_manager/logtest/detection` (`space`, identifiant de l'`integration`, `input` : événement
  normalisé en objet JSON) rend les règles de l'espace qui correspondent, sans rien écrire ;
- dans une alerte (finding), `wazuh.rule.id` d'une règle Custom est l'identifiant de sa copie dans Security Analytics
  (index `.opensearch-sap-custom-rules-config`, champ `rule.document.id` : identifiant Content Manager), et non
  l'identifiant Content Manager : Keryx accepte les deux ;
- droits du compte de lecture : `read` sur `wazuh-threatintel-rules*` et `.opensearch-sap-custom-rules-config` ; du
  compte d'écriture : `plugin:content_manager/rule/update`, `plugin:content_manager/promote/*`,
  `plugin:content_manager/logtest/detection` et les droits d'index que ces actions demandent (docs/regles-wazuh5.md).
  Ce rôle agit sur toutes les règles des espaces Draft, Test et Custom : d'où l'indexeur dédié.
"""
from __future__ import annotations

import base64
import http.client
import json
import time
from dataclasses import dataclass

from . import wazuh_agents as wa
from . import wazuh_context as wz
from .wazuh_regles import Refus
from .wazuh_sigma import UUID, _propre

__all__ = ["Refus", "Session", "deposer", "lire", "mettre_en_service", "precedent", "remettre", "tester", "verdict"]

INDEX_REGLES = "wazuh-threatintel-rules"
INDEX_INTEGRATIONS = "wazuh-threatintel-integrations"
INDEX_SAP = ".opensearch-sap-custom-rules-config"
CM = "/_plugins/_content_manager"
ESPACES = ("standard", "draft", "test", "custom")
LECTURE_TIMEOUT_S = 12.0
ENVOI_TIMEOUT_S = 90.0
ATTENTE_S = 20.0               # délai accordé à l'indexeur pour montrer une écriture ou une promotion
REGLES_MAX = 100               # règles lues ou écrites par fichier
REJEU_PAR_REGLAGE = 5
REJEU_MAX = 100


@dataclass
class Session:
    """Connexion à l'indexeur du client avec un compte (lecture ou écriture) ; authentification Basic à chaque requête."""
    cfg: wa.ApiConfig
    delai_s: float = LECTURE_TIMEOUT_S
    compte: str = "de lecture"
    deadline: float = 0.0
    sock: object = None

    def __post_init__(self):
        self.deadline = time.monotonic() + self.delai_s

    def call(self, method: str, path: str, corps: dict | None = None) -> tuple[int, dict]:
        basic = base64.b64encode(f"{self.cfg.username}:{self.cfg.password}".encode()).decode("ascii")
        headers = {"Authorization": f"Basic {basic}"}
        payload = None
        if corps is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(corps, ensure_ascii=False).encode("utf-8")
        try:
            if self.sock is None:
                self.sock = wz._connect(self.cfg.as_indexer(), self.deadline)
            status, data, reusable = wa._exchange(self.sock, self.cfg.endpoint, method, path, headers, payload, self.deadline)
            if not reusable:
                self.close()
        except wz.IndexerError as exc:
            self.close()
            raise wa.ApiError(exc.message, exc.reason) from exc
        except wa.ApiError as exc:
            self.close()
            raise wa.ApiError(exc.message.replace("L'API du manager Wazuh", "L'indexeur Wazuh"), exc.reason) from exc
        except TimeoutError as exc:
            self.close()
            raise wa.ApiError("L'indexeur Wazuh n'a pas répondu dans le délai imparti.", "delai") from exc
        except (OSError, http.client.HTTPException) as exc:
            self.close()
            raise wa.ApiError("La connexion à l'indexeur Wazuh a été interrompue.", "connexion") from exc
        if status == 401:
            raise wa.ApiError(f"L'indexeur Wazuh refuse le compte {self.compte} (identifiants).", "authentification")
        try:
            doc = json.loads(data) if data else {}
        except (ValueError, RecursionError):
            doc = None
        if not isinstance(doc, dict):
            raise wa.ApiError("La réponse de l'indexeur Wazuh n'est pas du JSON attendu.", "reponse_invalide")
        return status, doc

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None


def _texte(doc: dict) -> str:
    """Message d'erreur de l'indexeur, nettoyé et borné (jamais un corps entier)."""
    m = doc.get("message")
    if not isinstance(m, str):
        err = doc.get("error")
        m = err.get("reason") if isinstance(err, dict) else err if isinstance(err, str) else ""
    return wz.clean_text(m, 300) or "erreur"


def _chercher(s: Session, index: str, corps: dict, quoi: str, absent_ok: bool = False) -> list[dict]:
    status, doc = s.call("POST", f"/{index}/_search?ignore_unavailable=true&allow_no_indices=true", corps)
    if status == 403:
        raise wa.ApiError(f"Le compte {s.compte} de l'indexeur n'a pas le droit de lire {quoi} (index {index}).", "droits")
    if status == 404 and absent_ok:
        return []
    if status != 200:
        raise wa.ApiError(f"L'indexeur Wazuh a répondu par une erreur à la lecture ({status}).", f"statut_{status}")
    hits = (doc.get("hits") or {}).get("hits") if isinstance(doc.get("hits"), dict) else None
    if not isinstance(hits, list):
        raise wa.ApiError("La réponse de l'indexeur Wazuh n'est pas une recherche attendue.", "reponse_invalide")
    return [h["_source"] for h in hits if isinstance(h, dict) and isinstance(h.get("_source"), dict)]


def _documents(s: Session, ids: list[str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not ids:
        return out
    corps = {"size": len(ESPACES) * len(ids), "query": {"terms": {"document.id": ids}},
             "_source": ["document", "space.name", "hash.sha256"]}
    for src in _chercher(s, INDEX_REGLES, corps, "les règles"):
        espace = src["space"].get("name") if isinstance(src.get("space"), dict) else None
        d, empreinte = src.get("document"), src.get("hash")
        if not isinstance(d, dict) or not isinstance(espace, str) or d.get("id") not in ids or espace not in ESPACES:
            continue                                   # l'indexeur n'est pas cru sur parole
        r = out.setdefault(d["id"], {"id": d["id"], "espaces": {}, "empreintes": {}})
        r["espaces"][espace] = d
        r["empreintes"][espace] = empreinte.get("sha256") if isinstance(empreinte, dict) else None
    return out


def lire(s: Session, rule_ids: list[str]) -> dict[str, dict]:
    """Règles du client par identifiant connu de Keryx : l'identifiant Content Manager, ou celui que portent les
    alertes d'une règle Custom (copie de Security Analytics). Rend {identifiant: {"id", "espaces", "empreintes"}} ; une
    règle inconnue de l'indexeur est absente du résultat."""
    ids = sorted({x for x in rule_ids if UUID.match(x or "")})
    if len(ids) > REGLES_MAX:
        raise Refus(f"Plus de {REGLES_MAX} règles réglées pour ce client : Keryx n'en lit pas autant à la fois.")
    out = _documents(s, ids)
    reste = [x for x in ids if x not in out]
    if reste:
        # Identifiant vu dans les alertes : celui de la copie Security Analytics d'une règle Custom.
        corps = {"size": len(reste), "query": {"ids": {"values": reste}}, "_source": ["rule.document.id"]}
        status, doc = s.call("POST", f"/{INDEX_SAP}/_search?ignore_unavailable=true&allow_no_indices=true", corps)
        if status == 403:
            raise wa.ApiError(f"Le compte {s.compte} de l'indexeur n'a pas le droit de lire les identifiants des règles "
                              f"personnalisées (index {INDEX_SAP}).", "droits")
        if status not in (200, 404):
            raise wa.ApiError(f"L'indexeur Wazuh a répondu par une erreur à la lecture ({status}).", f"statut_{status}")
        copies: dict[str, str] = {}
        hits = (doc.get("hits") or {}).get("hits") if isinstance(doc.get("hits"), dict) else None
        for h in hits if isinstance(hits, list) else []:
            try:
                cm = h["_source"]["rule"]["document"]["id"]
            except (KeyError, TypeError):
                continue
            if h.get("_id") in reste and UUID.match(str(cm or "")):
                copies[h["_id"]] = cm
        trouves = _documents(s, sorted(set(copies.values())))
        for vu, cm in copies.items():
            if cm in trouves:
                out[vu] = trouves[cm]
    return out


def _ecrire(s: Session, ident: str, resource: dict) -> None:
    status, doc = s.call("PUT", f"{CM}/rules/{ident}", {"resource": resource})
    if status == 403:
        raise wa.ApiError("Le compte d'écriture des règles n'a pas le droit de modifier une règle "
                          "(plugin:content_manager/rule/update).", "droits")
    if status != 200:
        raise wa.ApiError(f"Modification de la règle refusée par Wazuh : {_texte(doc)} ({status}).", "depot")


def _promouvoir(s: Session, espace: str, ids: list[str]) -> None:
    changes = {k: [] for k in ("policy", "integrations", "kvdbs", "decoders", "filters")}
    changes["rules"] = [{"operation": "update", "id": i} for i in ids]
    status, doc = s.call("POST", f"{CM}/promote", {"space": espace, "changes": changes})
    if status == 403:
        raise wa.ApiError("Le compte d'écriture des règles n'a pas le droit de promouvoir une règle "
                          "(plugin:content_manager/promote).", "droits")
    if status != 200:
        # 400 : refus motivé de Wazuh (par exemple une désactivation qui laisserait un détecteur sans règle active).
        raise wa.ApiError(f"Promotion depuis l'espace {espace} refusée par Wazuh : {_texte(doc)} ({status}).",
                          "refus" if status == 400 else "promotion")


def _meme(lu, ecrit) -> bool:
    """La règle lue est-elle celle que Keryx a écrite ? L'indexeur complète une règle avec ses valeurs par défaut vides
    (`metadata.supports: []`, relevé sur 5.0.0) : un champ vide en plus ne fait pas une différence."""
    if isinstance(lu, dict) and isinstance(ecrit, dict):
        return all(k in lu and _meme(lu[k], v) for k, v in ecrit.items()) and \
            all(lu[k] in ([], {}, None, "") for k in lu if k not in ecrit)
    return lu == ecrit


def _attendre(s: Session, attendu: dict[str, dict], espace: str) -> None:
    """Relit les règles jusqu'à les voir, dans l'espace, telles que Keryx les a écrites."""
    fin = min(time.monotonic() + ATTENTE_S, s.deadline)
    while True:
        lues = _documents(s, sorted(attendu))
        if all(i in lues and espace in lues[i]["espaces"] and _meme(_propre(lues[i]["espaces"][espace]), r)
               for i, r in attendu.items()):
            return
        if time.monotonic() >= fin:
            raise wa.ApiError(f"Relecture : l'espace {espace} de l'indexeur ne montre pas les règles telles que Keryx les "
                              "a écrites.", "relecture")
        time.sleep(0.5)


def precedent(s: Session, plan: dict[str, dict], actuelles: dict[str, dict]) -> dict[str, dict]:
    """Avant toute écriture : les règles sont dans le même état dans les espaces Draft, Test et Custom (personne n'a de
    modification en préparation, que l'envoi emporterait) et la règle en service est celle qui a servi à générer.
    Rend les règles en service, à remettre en cas de refus ou de retour arrière."""
    lues = _documents(s, sorted(plan))
    out = {}
    for ident in sorted(plan):
        r = lues.get(ident)
        if r is None or "custom" not in r["espaces"]:
            raise Refus(f"La règle {ident} n'est plus en service dans l'indexeur : régénérer le fichier.")
        en_service = _propre(r["espaces"]["custom"])
        if any(x not in r["espaces"] or _propre(r["espaces"][x]) != en_service for x in ("draft", "test")):
            raise Refus(f"La règle {ident} a une modification en préparation dans Wazuh (espaces Draft ou Test différents "
                        "de l'espace Custom) : la terminer ou l'annuler dans Wazuh avant l'envoi.")
        out[ident] = en_service
        if out[ident] != actuelles.get(ident):
            raise Refus(f"La règle {ident} a changé dans Wazuh depuis la génération du fichier : recommencer l'envoi.")
    return out


def deposer(s: Session, plan: dict[str, dict]) -> None:
    """Écrit les règles dans l'espace Draft puis les promeut dans l'espace Test : rien ne change en service."""
    if not plan:
        return
    for ident in sorted(plan):
        _ecrire(s, ident, plan[ident])
    _attendre(s, plan, "draft")
    _promouvoir(s, "draft", sorted(plan))
    _attendre(s, plan, "test")


def mettre_en_service(s: Session, plan: dict[str, dict]) -> None:
    """Promeut dans l'espace Custom les règles de l'espace Test, si elles y sont encore telles que Keryx les a écrites."""
    if not plan:
        return
    lues = _documents(s, sorted(plan))
    for ident, r in plan.items():
        if ident not in lues or "test" not in lues[ident]["espaces"] or not _meme(_propre(lues[ident]["espaces"]["test"]), r):
            raise Refus(f"La règle {ident} n'est plus, dans l'espace Test, celle que Keryx a essayée : refaire l'envoi.")
    _promouvoir(s, "test", sorted(plan))
    _attendre(s, plan, "custom")


def remettre(s: Session, avant: dict[str, dict], en_service: bool) -> None:
    """Remet les règles d'avant l'envoi dans les espaces Draft et Test, et dans l'espace Custom si l'envoi y était."""
    deposer(s, avant)
    if en_service and avant:
        _promouvoir(s, "test", sorted(avant))
        _attendre(s, avant, "custom")


def integrations(s: Session, ids: list[str], espace: str = "test") -> dict[str, str]:
    """{identifiant de règle: identifiant de son intégration dans l'espace}, pour l'essai."""
    if not ids:
        return {}
    corps = {"size": 4 * len(ids), "query": {"bool": {"filter": [{"terms": {"document.rules": ids}},
                                                                {"term": {"space.name": espace}}]}},
             "_source": ["document.id", "document.rules"]}
    out = {}
    for src in _chercher(s, INDEX_INTEGRATIONS, corps, "les intégrations", absent_ok=True):
        d = src.get("document") if isinstance(src.get("document"), dict) else {}
        if UUID.match(str(d.get("id") or "")):
            for r in d["rules"] if isinstance(d.get("rules"), list) else []:
                if isinstance(r, str) and r in ids:
                    out.setdefault(r, d["id"])
    return out


def tester(s: Session, espace: str, integration: str, evenement: dict, ident: str) -> dict:
    """L'événement normalisé est-il détecté par la règle dans cet espace ? Rien n'est écrit dans l'indexeur."""
    status, doc = s.call("POST", f"{CM}/logtest/detection", {"space": espace, "integration": integration, "input": evenement})
    if status == 403:
        raise wa.ApiError("Le compte d'écriture des règles n'a pas le droit d'essayer une règle "
                          "(plugin:content_manager/logtest/detection).", "droits")
    m = doc.get("message")
    if status != 200 or not isinstance(m, dict) or not isinstance(m.get("matches"), list):
        raise wa.ApiError(f"Essai refusé par Wazuh : {_texte(doc)} ({status}).", "logtest")
    for x in m["matches"]:
        rule = x.get("rule") if isinstance(x, dict) and isinstance(x.get("rule"), dict) else {}
        if rule.get("id") == ident:
            return {"detecte": True, "niveau": wz.clean_text(rule.get("level"), 20) or None}
    return {"detecte": False, "niveau": None}


def verdict(type_: str, vise: bool, niveau_cible: str | None, avant: dict, apres: dict) -> str:
    """Comparaison de la règle en service (avant) et de la règle à l'essai (après) sur un événement conservé.
    non_concluant : la règle en service ne détecte pas l'événement rejoué (il n'est pas reproduit à l'identique)."""
    if not avant["detecte"]:
        return "non_concluant"
    if type_ == "exception":
        return "ok" if apres["detecte"] != vise else "ko"
    if type_ == "desactivation":
        return "ko" if apres["detecte"] else "ok"
    return "ok" if apres["detecte"] and apres["niveau"] == niveau_cible else "ko"
