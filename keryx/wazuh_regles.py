"""Envoi par Keryx du fichier de règles d'un client à son manager Wazuh 4.x (ADR-0040, lot 8 ; amende l'ADR-0030 pour
ces seuls clients).

Keryx n'écrit que son propre fichier, `etc/rules/keryx_<CLE>.xml`, avec un second compte d'API dédié, distinct du compte
de lecture du parc, ouvert avec l'accord écrit du client, et seulement sur un manager déclaré dédié au client. Le
connecteur est celui du parc (wazuh_agents._exchange sur wazuh_context._connect) : adresse contrôlée, TLS vérifié,
aucune redirection suivie, réponse bornée.

Vérifié contre un manager Wazuh 4.14.10 (22/12/2026) :
- `PUT /rules/files/{nom}?overwrite=true` (corps application/octet-stream) écrit `etc/rules/{nom}` ; un XML mal formé
  est refusé au dépôt (code 1113) et rien n'est écrit ; sans `overwrite`, un fichier existant est refusé (1905).
- `GET /rules/files/{nom}?raw=true` rend le contenu ; un fichier absent répond 200 avec l'erreur 1415.
- Une session `PUT /logtest` neuve lit les fichiers de règles sur le disque : le fichier déposé est testé avant tout
  rechargement, sans effet sur l'analyse en cours. `DELETE /logtest/sessions/{jeton}` ferme la session.
- `PUT /manager/analysisd/reload` recharge les règles ; les règles ignorées y sont signalées dans le message (7617,
  7619…), sans échec de la requête. `/manager/configuration/validation` ne contrôle pas les fichiers de règles.
- Droits : `rules:read` et `rules:delete` se limitent au fichier (`rule:file:keryx_<CLE>.xml`), `rules:update` et
  `logtest:run` non (`*:*`) ; le rechargement demande `manager:read` et `manager:restart` (facultatifs : sans eux,
  le rechargement se fait à la main).
"""
from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass

from . import wazuh_agents as wa
from . import wazuh_context as wz

TOTAL_TIMEOUT_S = 90.0         # authentification, lecture, dépôt, rejeu (100 sessions au plus), remise éventuelle
REJEU_PAR_REGLAGE = 5          # alertes visées, puis autant d'alertes non visées, par réglage
REJEU_MAX = 100                # sessions logtest par envoi
_NOM = re.compile(r"^keryx_[A-Z0-9]{1,16}\.xml$")


class Refus(Exception):
    """Envoi impossible pour ce client : `message`, écrit par Keryx, est affiché tel quel."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


@dataclass
class Session:
    cfg: wa.ApiConfig
    deadline: float = 0.0
    sock: object = None
    bearer: dict | None = None

    def __post_init__(self):
        self.deadline = time.monotonic() + TOTAL_TIMEOUT_S

    def _call(self, method: str, path: str, headers: dict, payload: bytes | None = None) -> tuple[int, bytes]:
        if self.sock is None:
            self.sock = wz._connect(self.cfg.as_indexer(), self.deadline)
        status, data, reusable = wa._exchange(self.sock, self.cfg.endpoint, method, path, headers, payload, self.deadline)
        if not reusable:
            self.sock.close()
            self.sock = None
        return status, data

    def call(self, method: str, path: str, payload: bytes | None = None, content_type: str | None = None) -> tuple[int, bytes]:
        try:
            if self.bearer is None:
                basic = base64.b64encode(f"{self.cfg.username}:{self.cfg.password}".encode()).decode("ascii")
                status, data = self._call("POST", "/security/user/authenticate", {"Authorization": f"Basic {basic}"})
                if status in (401, 403):
                    raise wa.ApiError("L'API du manager Wazuh refuse le compte d'écriture des règles (identifiants ou droits).",
                                      "authentification")
                if status != 200:
                    raise wa.ApiError(f"L'API du manager Wazuh a répondu par une erreur à l'authentification ({status}).",
                                      f"statut_{status}")
                token = _objet(wa._json(data, "authentification").get("data")).get("token")
                if not isinstance(token, str) or not token or len(token) > 8192 or any(c in token for c in "\r\n "):
                    raise wa.ApiError("L'API du manager Wazuh n'a pas renvoyé de jeton utilisable.", "jeton")
                self.bearer = {"Authorization": f"Bearer {token}"}
            headers = dict(self.bearer)
            if content_type:
                headers["Content-Type"] = content_type
            return self._call(method, path, headers, payload)
        except wz.IndexerError as exc:
            raise wa._api_message(exc) from exc
        except TimeoutError as exc:
            raise wa.ApiError("L'API du manager Wazuh n'a pas répondu dans le délai imparti.", "delai") from exc
        except OSError as exc:
            raise wa.ApiError("La connexion à l'API du manager Wazuh a été interrompue.", "connexion") from exc

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None


def _droits(status: int, quoi: str) -> None:
    if status in (401, 403):
        raise wa.ApiError(f"Le compte d'écriture des règles n'a pas le droit de {quoi}.", "droits")


def _objet(v) -> dict:
    """La réponse du manager n'est pas crue sur parole : ce qui devrait être un objet et n'en est pas un est vide."""
    return v if isinstance(v, dict) else {}


def _liste(v) -> list:
    return v if isinstance(v, list) else []


def _codes_d_echec(doc: dict) -> list:
    return [_objet(_objet(f).get("error")).get("code") for f in _liste(_objet(doc.get("data")).get("failed_items"))]


def _echec(doc: dict) -> str | None:
    """Premier refus d'une réponse « affected_items / failed_items » de Wazuh, nettoyé et borné."""
    for f in _liste(_objet(doc.get("data")).get("failed_items")):
        err = f.get("error") if isinstance(f, dict) and isinstance(f.get("error"), dict) else {}
        return f"{wz.clean_text(err.get('message'), 300)} ({err.get('code')})"
    if doc.get("error") not in (0, None):
        return wz.clean_text(doc.get("message") or doc.get("detail") or doc.get("title"), 300) or "erreur"
    return None


def nom_valide(nom: str) -> str:
    if not _NOM.match(nom):
        raise Refus("Keryx n'écrit que son propre fichier de règles (keryx_<CLE>.xml).")
    return nom


def version(s: Session) -> str | None:
    status, data = s.call("GET", "/")
    return wa.version_of(_objet(wa._json(data, "version").get("data")).get("api_version")) if status == 200 else None


def lire(s: Session, nom: str) -> str | None:
    """Contenu actuel du fichier, ou None s'il n'existe pas."""
    status, data = s.call("GET", f"/rules/files/{nom_valide(nom)}?raw=true")
    _droits(status, "lire son fichier de règles (rules:read)")
    if status != 200:
        raise wa.ApiError(f"L'API du manager Wazuh a répondu par une erreur à la lecture du fichier ({status}).", f"statut_{status}")
    try:
        doc = json.loads(data)
    except ValueError:
        doc = None
    if isinstance(doc, dict) and "data" in doc:            # réponse d'erreur en JSON : 1415, fichier absent
        if 1415 in _codes_d_echec(doc):
            return None
        raise wa.ApiError(f"Lecture du fichier refusée par Wazuh : {_echec(doc)}.", "lecture")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise wa.ApiError("Le fichier présent sur le manager n'est pas du texte UTF-8.", "lecture") from exc


def deposer(s: Session, nom: str, contenu: str) -> None:
    status, data = s.call("PUT", f"/rules/files/{nom_valide(nom)}?overwrite=true", contenu.encode("utf-8"),
                          "application/octet-stream")
    _droits(status, "déposer son fichier de règles (rules:update et rules:delete)")
    doc = wa._json(data, "dépôt") if data else {}
    refus = _echec(doc)
    if status != 200 or refus:
        raise wa.ApiError(f"Dépôt du fichier refusé par Wazuh : {refus or status}.", "depot")


def supprimer(s: Session, nom: str) -> None:
    status, data = s.call("DELETE", f"/rules/files/{nom_valide(nom)}")
    _droits(status, "retirer son fichier de règles (rules:delete)")
    doc = wa._json(data, "suppression") if data else {}
    codes = _codes_d_echec(doc)
    if status != 200 or (_echec(doc) and 1906 not in codes):        # 1906 : déjà absent
        raise wa.ApiError(f"Retrait du fichier refusé par Wazuh : {_echec(doc) or status}.", "suppression")


def remettre(s: Session, nom: str, precedent: str | None) -> None:
    """Remet le fichier tel qu'il était avant l'envoi (ou le retire s'il n'existait pas)."""
    if precedent is None or precedent == "":
        supprimer(s, nom)
    else:
        deposer(s, nom, precedent)


def rejouer(s: Session, event: str, log_format: str, location: str) -> dict:
    """Une alerte rejouée dans une session logtest neuve (qui lit les règles sur le disque), puis la session fermée."""
    body = json.dumps({"event": event, "log_format": log_format, "location": location}).encode("utf-8")
    status, data = s.call("PUT", "/logtest", body, "application/json")
    _droits(status, "rejouer des alertes (logtest:run)")
    doc = wa._json(data, "logtest")
    if status != 200 or doc.get("error") not in (0, None):
        raise wa.ApiError(f"Rejeu refusé par Wazuh : {_echec(doc) or status}.", "logtest")
    d = _objet(doc.get("data"))
    token = d.get("token")
    if isinstance(token, str) and re.fullmatch(r"[0-9a-f]{1,32}", token):
        try:
            s.call("DELETE", f"/logtest/sessions/{token}")
        except wa.ApiError:
            pass                        # une session non fermée expire d'elle-même
    rule = _objet(_objet(d.get("output")).get("rule"))
    try:
        niveau = int(rule.get("level")) if rule.get("level") is not None else None
    except (TypeError, ValueError):
        niveau = None
    return {"regle": str(rule.get("id")) if rule.get("id") is not None else None, "niveau": niveau,
            "alerte": bool(d.get("alert"))}


def recharger(s: Session) -> str:
    """Recharge les règles de l'analyse ; rend le message du manager (avertissements compris)."""
    status, data = s.call("PUT", "/manager/analysisd/reload")
    if status in (401, 403):
        raise wa.ApiError("Le compte d'écriture des règles n'a pas le droit de recharger les règles (manager:read et "
                          "manager:restart) : recharger à la main sur le manager.", "droits_rechargement")
    doc = wa._json(data, "rechargement")
    refus = _echec(doc)
    if status != 200 or refus:
        raise wa.ApiError(f"Rechargement refusé par Wazuh : {refus or status}.", "rechargement")
    data = doc.get("data")
    items = data.get("affected_items") if isinstance(data, dict) else None
    if (data is not None and not isinstance(data, dict)) or (items is not None and not isinstance(items, list)):
        raise wa.ApiError("La réponse de l'API du manager Wazuh (rechargement) n'a pas la forme attendue.", "reponse_invalide")
    return wz.clean_text("; ".join(str(i.get("msg", "")) for i in items or [] if isinstance(i, dict)), 2000) or ""


AVERTISSEMENT = re.compile(r"\((\d{4})\):")


def avertissements(message: str) -> list[str]:
    """Codes Wazuh signalés au rechargement (règle ignorée, if_sid introuvable…)."""
    return sorted(set(AVERTISSEMENT.findall(message or "")))


# ---------------------------------------------------------------- rejeu des alertes conservées
def evenement(alerte: dict) -> tuple[str, str, str] | None:
    """(événement, format, location) pour logtest à partir d'une alerte Wazuh conservée ; None si elle ne se rejoue pas
    (pas de texte d'origine). La location d'un agent est « (nom) adresse->chemin », comme à la réception."""
    log = alerte.get("full_log")
    if not isinstance(log, str) or not log.strip() or len(log) > 65536:
        return None
    agent = alerte.get("agent") if isinstance(alerte.get("agent"), dict) else {}
    chemin = str(alerte.get("location") or "")
    nom, ip = str(agent.get("name") or ""), str(agent.get("ip") or "any")
    location = f"({nom}) {ip}->{chemin}" if agent.get("id") not in (None, "000") and nom else chemin
    decoder = alerte.get("decoder") if isinstance(alerte.get("decoder"), dict) else {}
    fmt = "eventchannel" if chemin == "EventChannel" else "json" if decoder.get("name") == "json" else "syslog"
    return log, fmt, location


def verdict(attendu_vise: bool, numero: int, regle_origine: str, r: dict) -> str:
    """ok : la règle de Keryx s'applique à une alerte visée, ou ne s'applique pas à une autre ; ko : l'inverse ;
    non_concluant : alerte visée dont la règle d'origine n'est pas reproduite par le rejeu (corrélation, par exemple)."""
    if attendu_vise:
        if r["regle"] == str(numero):
            return "ok"
        return "ko" if r["regle"] == regle_origine else "non_concluant"
    return "ko" if r["regle"] == str(numero) else "ok"
