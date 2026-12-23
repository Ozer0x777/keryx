"""Réception des alertes de Wazuh 5 : Keryx lit lui-même les findings dans l'indexeur de chaque client (ADR-0047).

[PDIS IV.2.1.w contenu du ticket ; IV.2.1.aa contexte rattaché ; IV.2.1.bb registre par client ; IV.3.8.g cloisonnement ;
IV.3.9.c journalisation] Wazuh 5 n'a plus de bloc <integration> : au lieu de recevoir les alertes, Keryx les lit dans
`wazuh-findings-v5-*`, avec le compte de lecture de l'indexeur déjà réglé pour le client, par le même connecteur que le
contexte Wazuh (adresse contrôlée, TLS, aucune redirection ; ADR-0021). Tâche de fond du registre (ADR-0043).

Rien ne se perd pendant une panne de Keryx ou de l'indexeur :
- curseur par client, en base : la date du dernier finding traité. Chaque passage relit depuis le curseur moins une
  fenêtre (KERYX_WAZUH5_FENETRE_S) : un finding est écrit une à deux minutes après son événement, avec la date de
  l'événement, et un journal peut arriver en retard ;
- dédoublonnage sur l'identifiant du finding (`_id` du document), celui des alertes brutes et des alertes écartées :
  un finding relu n'est jamais compté deux fois ;
- un passage interrompu (arrêt, panne, plafond par passage) reprend à la position exacte où il s'est arrêté ;
- un finding que Keryx ne sait pas lire est compté et journalisé, jamais ignoré en silence.

Cloisonnement : un finding lu par la connexion d'un client n'est rattaché qu'à ce client. Quand un autre client peut
lire les mêmes index, la lecture est refusée tant que chacun n'a pas sa source (cluster ou groupe d'agents, ADR-0031) ;
la requête est bornée par cette source et chaque finding reçu est revérifié.

Forme des findings et comportement de l'indexeur relevés le 23/12/2026 sur `wazuh/wazuh-indexer:5.0.0`.
"""
from __future__ import annotations

import base64
import http.client
import json
import logging
import ssl
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import alerte_wazuh, astreinte, audit, portee, sortie_http
from . import wazuh_agents as wa
from . import wazuh_context as wz
from .config import Settings
from .ids import as_utc, parse_timestamp_strict, rfc3339, utcnow
from .ingest import AlertRejected, ingest_alert
from .models import RegleClient, Tenant
from .notify import immediat, send_pending
from .severity import NIVEAUX_WAZUH5

log = logging.getLogger("keryx.wazuh5")

ACTEUR = "wazuh5:indexeur"
PAGES = (100, 10, 1)                    # findings par requête ; réduit quand la réponse dépasse la taille admise
MAX_REPONSE = 8 * 1024 * 1024
DELAI_REQUETE_S = 20.0
ESSAIS_MAX = 3                          # échecs de suite sur un même finding avant de l'abandonner, avec une trace
# Champs gardés d'un finding trop volumineux pour être lu en entier (le reste est dans l'indexeur du client).
CHAMPS_REDUITS = ["@timestamp", "wazuh", "event.doc_id", "event.index", "event.action", "event.category", "event.outcome",
                  "source.ip", "destination.ip", "user.name", "user.target.name", "process.name", "file.path", "host.name"]


class Refus(Exception):
    """La lecture n'est pas faite pour ce client : `message` est montré à l'Admin, `reason` va dans l'audit."""

    def __init__(self, message: str, reason: str):
        super().__init__(message)
        self.message, self.reason = message, reason


def niveaux_admis(settings: Settings) -> list[str]:
    seuil = settings.min_niveau_wazuh5 if settings.min_niveau_wazuh5 in NIVEAUX_WAZUH5 else "medium"
    return list(NIVEAUX_WAZUH5[NIVEAUX_WAZUH5.index(seuil):])


def configuration(db: DbSession, settings: Settings, box, t: Tenant) -> wz.IndexerConfig:
    """Accès à l'indexeur du client pour lire ses findings, ou Refus. Refusé sans compte de lecture, quand un autre
    client peut lire les mêmes index sans source distincte, ou quand la source ne borne rien en Wazuh 5."""
    if not wz.context_configured(t):
        raise Refus("L'indexeur Wazuh de ce client n'est pas réglé (adresse et compte de lecture).", "non_configure")
    if wz.source_conflict(db, t) is not None:
        raise Refus("Un autre client peut lire les mêmes index sans source Wazuh distincte pour chacun : la lecture des "
                    "alertes est refusée tant qu'un Admin n'a pas réglé la source (cluster ou groupe d'agents) de ces "
                    "clients.", "source_manquante")
    try:
        cfg = wz.IndexerConfig(
            endpoint=wz.parse_indexer_url(t.wazuh_indexer_url, settings.wazuh_allow_loopback),
            username=box.decrypt(t.wazuh_indexer_user, f"wazuh_indexer_user:{t.id}"),
            password=box.decrypt(t.wazuh_indexer_password, f"wazuh_indexer_password:{t.id}"),
            tls_verify=t.wazuh_tls_verify, ca_pem=t.wazuh_ca_pem, allow_loopback=settings.wazuh_allow_loopback,
            source=t.wazuh_indexer_source)
        return wz.pour_version(cfg, "5", wz.FINDINGS_PATTERN, wz.groupes_des_autres(db, t))
    except wz.ConfigError as exc:
        raise Refus(f"Réglage de l'indexeur refusé : {exc}", "reglage_refuse") from None
    except Exception:  # noqa: BLE001 - clé maîtresse changée : compte indéchiffrable
        raise Refus("Le compte de lecture de l'indexeur Wazuh n'est plus lisible : un Admin doit le ressaisir.",
                    "compte_illisible") from None


def requete(cfg: wz.IndexerConfig, depuis: datetime, niveaux: list[str], taille: int, apres: list | None,
            champs: list[str] | None = None) -> dict:
    """Findings du client à partir de `depuis`, du plus ancien au plus récent, départagés par leur identifiant."""
    body = {
        "size": taille, "track_total_hits": False,
        "query": {"bool": {"filter": [
            {"range": {wz.TIME_FIELD_5: {"gte": rfc3339(depuis), "format": "strict_date_optional_time"}}},
            {"terms": {"wazuh.rule.level": niveaux}},
            *wz.source_filter(cfg),
        ]}},
        "sort": [{wz.TIME_FIELD_5: {"order": "asc"}}, {"_id": {"order": "asc"}}],
    }
    if champs:
        body["_source"] = champs
    if apres:
        body["search_after"] = apres
    return body


def _chercher(cfg: wz.IndexerConfig, body: dict, max_octets: int = MAX_REPONSE) -> list[dict]:
    """Une recherche sur une connexion neuve, contrôlée comme celle du contexte Wazuh. Lève wz.IndexerError."""
    deadline = time.monotonic() + DELAI_REQUETE_S
    path = (f"{cfg.endpoint.base_path}/{quote(cfg.index_pattern, safe='*._-')}/_search"
            "?ignore_unavailable=true&allow_no_indices=true")
    credentials = base64.b64encode(f"{cfg.username}:{cfg.password}".encode("utf-8")).decode("ascii")
    sock = None
    try:
        sock = wz._connect(cfg, deadline)
        status, data, _ = sortie_http.echanger(
            sock, "POST", path, cfg.endpoint.host, cfg.endpoint.port,
            {"Authorization": f"Basic {credentials}", "Content-Type": "application/json", "Accept": "application/json",
             "User-Agent": "keryx"}, json.dumps(body).encode("utf-8"), deadline, max_octets, statuts_sans_lecture=(401, 403))
    except wz.IndexerError:
        raise
    except sortie_http.RedirectionRefusee:
        raise wz.IndexerError(502, "L'indexeur Wazuh a répondu par une redirection : Keryx ne la suit pas.", "redirection") from None
    except sortie_http.ReponseTropGrande:
        raise wz._trop_grande() from None
    except TimeoutError as exc:
        raise wz.IndexerError(503, "L'indexeur Wazuh n'a pas répondu dans le délai imparti.", "delai") from exc
    except ssl.SSLError as exc:
        raise wz.IndexerError(502, "La liaison TLS avec l'indexeur Wazuh a été interrompue.", "tls") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise wz.IndexerError(503, "La liaison avec l'indexeur Wazuh a été interrompue.", "liaison_interrompue") from exc
    finally:
        if sock is not None:
            sock.close()
    if status in (401, 403):
        raise wz.IndexerError(502, "L'indexeur Wazuh refuse le compte de lecture configuré (identifiants, ou droit de "
                                   f"lecture sur {cfg.index_pattern}).", "authentification")
    if status != 200:
        raise wz.IndexerError(502, f"L'indexeur Wazuh a répondu par une erreur ({status}).", f"statut_{status}")
    try:
        hits = json.loads(data)["hits"]["hits"]
        if not isinstance(hits, list):
            raise TypeError
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise wz.IndexerError(502, "La réponse de l'indexeur Wazuh n'est pas celle d'une recherche OpenSearch.",
                              "reponse_invalide") from exc
    return [h for h in hits[: body["size"]] if isinstance(h, dict)]


def lire_page(cfg: wz.IndexerConfig, depuis: datetime, niveaux: list[str], apres: list | None) -> tuple[list[dict], bool]:
    """Une page de findings et « page pleine » (il peut en rester). Si la réponse dépasse la taille admise, la page
    est réduite ; un finding seul trop volumineux est lu sans ses champs encombrants et marqué `_tronque`."""
    for taille in PAGES:
        try:
            hits = _chercher(cfg, requete(cfg, depuis, niveaux, taille, apres))
            return hits, len(hits) >= taille
        except wz.IndexerError as exc:
            if exc.reason != "reponse_trop_grande":
                raise
    hits = _chercher(cfg, requete(cfg, depuis, niveaux, 1, apres, CHAMPS_REDUITS))
    for h in hits:
        h["_tronque"] = True
    return hits, bool(hits)


def _date(h: dict) -> datetime | None:
    src = h.get("_source")
    v = src.get(wz.TIME_FIELD_5) if isinstance(src, dict) else None
    return parse_timestamp_strict(alerte_wazuh.horodatage_iso(v)) if isinstance(v, str) else None


def _document(h: dict) -> dict:
    """Ce que Keryx conserve d'un finding : le résultat de recherche tel qu'il a été lu, sans les champs de tri."""
    doc = {"_index": str(h.get("_index") or "")[:255], "_id": h.get("_id"), "_source": h.get("_source")}
    if h.get("_tronque"):
        doc["_tronque"] = True
    return doc


def _etat(db: DbSession, t: Tenant, erreur: str | None, reason: str | None = None) -> None:
    """Dernier échec du client ; le journal d'audit ne reçoit que les changements d'état (pas une ligne par passage)."""
    if erreur:
        if t.wazuh5_erreur != erreur[:300]:
            audit.record(db, "keryx", "wazuh5.lecture_echec", "tenant", t.key, t.id, {"erreur": reason or "inconnue"})
        t.wazuh5_erreur = erreur[:300]
        return
    if t.wazuh5_erreur:
        audit.record(db, "keryx", "wazuh5.lecture_retablie", "tenant", t.key, t.id, {})
    t.wazuh5_erreur = None
    t.wazuh5_lu_at = utcnow()


def relever_client(session_factory, settings: Settings, box, tenant_id: str, arret: threading.Event | None = None) -> dict:
    """Un passage pour un client : lit les findings depuis le curseur, les passe à l'ingestion ordinaire, avance le
    curseur. Renvoie le compte de ce qui a été fait, ou {"erreur": ...}. Ne lève pas."""
    arret = arret or threading.Event()
    bilan = {"lus": 0, "created": 0, "merged": 0, "duplicate": 0, "ignored": 0, "ecartee": 0, "battement": 0,
             "hors_source": 0, "rejetes": 0, "abandonnes": 0}
    with portee.session_systeme(session_factory, "lecture des alertes de Wazuh 5") as db:
        t = db.get(Tenant, tenant_id)
        if t is None or not t.wazuh5_ingestion:
            return {}
        cle = t.key
        try:
            cfg = configuration(db, settings, box, t)
        except Refus as exc:
            _etat(db, t, exc.message, exc.reason)
            db.commit()
            return {"erreur": exc.message}
        now = utcnow()
        if t.wazuh5_curseur is None:
            t.wazuh5_curseur = now
        reprise = t.wazuh5_reprise if isinstance(t.wazuh5_reprise, dict) else {}
        depuis = parse_timestamp_strict(reprise.get("depuis")) or as_utc(t.wazuh5_curseur) - timedelta(seconds=settings.wazuh5_fenetre_s)
        apres = reprise.get("apres") if isinstance(reprise.get("apres"), list) else None
        curseur, battement = as_utc(t.wazuh5_curseur), bool(t.battement_active)
        periode = int(t.battement_periode_min or 5)
        db.commit()
    niveaux = niveaux_admis(settings)
    notifications: list[str] = []
    complet = False
    try:
        while not arret.is_set() and bilan["lus"] < settings.wazuh5_max_par_passage:
            hits, pleine = lire_page(cfg, depuis, niveaux, apres)      # aucune transaction ouverte pendant l'appel sortant
            for h in hits:
                if arret.is_set() or bilan["lus"] >= settings.wazuh5_max_par_passage:
                    pleine = True      # passage coupé : la suite au prochain, depuis la position de reprise
                    break
                bilan["lus"] += 1
                quand = _date(h)
                if quand is not None and quand > curseur:
                    curseur = quand
                position = h.get("sort") if isinstance(h.get("sort"), list) else None
                if position is None:
                    raise wz.IndexerError(502, "L'indexeur Wazuh n'a pas renvoyé la position des findings.", "reponse_invalide")
                notifications += _traiter(session_factory, settings, tenant_id, cfg, h, depuis, position, bilan)
                apres = position
            if not pleine:
                complet = not arret.is_set()
                break
    except wz.IndexerError as exc:
        log.warning("Wazuh 5 : lecture des findings du client %s en échec (%s)", cle, exc.reason)
        with portee.session_systeme(session_factory, "lecture des alertes de Wazuh 5") as db:
            _etat(db, db.get(Tenant, tenant_id), exc.message, exc.reason)
            db.commit()
        _envoyer(session_factory, settings, notifications)
        return {**bilan, "erreur": exc.message}
    evenement_recent = _evenement_recent(cfg, periode) if complet and battement else False
    with portee.session_systeme(session_factory, "lecture des alertes de Wazuh 5") as db:
        t = db.get(Tenant, tenant_id)
        if not t.wazuh5_ingestion:
            return bilan           # lecture coupée par un Admin pendant le passage
        if complet:
            # Passage terminé : le curseur avance au dernier finding vu, jamais au-delà de maintenant (une horloge
            # d'agent en avance ne fait pas sauter la suite), et la position de reprise est oubliée.
            t.wazuh5_curseur, t.wazuh5_reprise = min(curseur, utcnow()), None
        _etat(db, t, None)
        if bilan["hors_source"]:
            audit.record(db, "keryx", "wazuh5.findings_hors_source", "tenant", t.key, t.id, {"ecartes": bilan["hors_source"]})
        if evenement_recent:
            # Battement de cœur en Wazuh 5 (ADR-0047) : l'indexeur a répondu et un événement de la source du client
            # y a été écrit dans la période.
            notifications += [n.id for n in astreinte.receive_heartbeat(db, settings, t, f"indexeur:{cfg.endpoint.label}")
                              if n.status in ("en_attente", "sans_destinataire")]
        _correspondances(db, t, cfg)
        db.commit()
    _envoyer(session_factory, settings, notifications)
    return bilan


def _traiter(session_factory, settings: Settings, tenant_id: str, cfg: wz.IndexerConfig, h: dict, depuis: datetime,
             position: list, bilan: dict) -> list[str]:
    """Un finding, dans sa propre transaction : contrôle de la source, ingestion, position de reprise. Une erreur
    inattendue arrête le passage (wz.IndexerError) et sera réessayée ; au troisième échec de suite sur le même finding,
    il est abandonné avec une trace au journal d'audit, pour ne pas bloquer ceux qui suivent."""
    ident = h.get("_id") if isinstance(h.get("_id"), str) else None
    src = h.get("_source")
    reprise = {"depuis": rfc3339(depuis), "apres": position}
    with portee.session_systeme(session_factory, "lecture des alertes de Wazuh 5") as db:
        t = db.get(Tenant, tenant_id)
        notifications: list[str] = []
        try:
            if not ident or not isinstance(src, dict):
                bilan["rejetes"] += 1
            elif not wz.from_source(src, cfg.source, "5", cfg.groupes_exclus):
                bilan["hors_source"] += 1      # jamais le finding d'un autre client, même renvoyé par l'indexeur
            else:
                doc = _document(h)
                try:
                    alerte_wazuh.lire(doc)
                    res = ingest_alert(db, settings, t, doc, actor=ACTEUR)
                except AlertRejected as exc:
                    db.rollback()
                    t = db.get(Tenant, tenant_id)
                    bilan["rejetes"] += 1
                    audit.record(db, "keryx", "wazuh5.finding_rejete", "tenant", t.key, t.id,
                                 {"finding": ident[:64], "motif": str(exc)[:200]})
                else:
                    bilan[res.status] = bilan.get(res.status, 0) + 1
                    notifications = [n.id for n in res.notifications if n.status in ("en_attente", "sans_destinataire")]
            t.wazuh5_reprise = reprise
            db.commit()
            return notifications
        except Exception as exc:  # noqa: BLE001 - un finding qui fait échouer l'ingestion ne doit ni se perdre ni tout bloquer
            db.rollback()
            t = db.get(Tenant, tenant_id)
            avant = t.wazuh5_reprise if isinstance(t.wazuh5_reprise, dict) else {}
            essais = (avant.get("essais", 0) + 1) if avant.get("echec") == ident else 1
            log.error("Wazuh 5 : finding %s du client %s non traité (%s), essai %d", ident, t.key, type(exc).__name__, essais)
            if essais >= ESSAIS_MAX:
                bilan["abandonnes"] += 1
                audit.record(db, "keryx", "wazuh5.finding_abandonne", "tenant", t.key, t.id,
                             {"finding": (ident or "")[:64], "index": str(h.get("_index") or "")[:255],
                              "erreur": type(exc).__name__, "essais": essais})
                t.wazuh5_reprise = reprise
                db.commit()
                return []
            t.wazuh5_reprise = {**{k: v for k, v in avant.items() if k in ("depuis", "apres")}, "echec": ident, "essais": essais}
            if "depuis" not in t.wazuh5_reprise:
                t.wazuh5_reprise["depuis"] = rfc3339(depuis)
            db.commit()
            raise wz.IndexerError(500, "Un finding n'a pas pu être traité par Keryx : nouvel essai au prochain passage.",
                                  f"ingestion_{type(exc).__name__}") from exc


def _evenement_recent(cfg: wz.IndexerConfig, minutes: int) -> bool:
    """Un événement de la source du client a-t-il été écrit dans l'indexeur depuis `minutes` ? Faux en cas d'échec."""
    evenements = replace(cfg, index_pattern=wz.EVENTS_PATTERN)
    body = {"size": 1, "track_total_hits": False, "_source": [wz.TIME_FIELD_5, "wazuh.cluster.name", "wazuh.agent.groups"],
            "query": {"bool": {"filter": [{"range": {wz.TIME_FIELD_5: {"gte": f"now-{max(1, minutes)}m"}}},
                                          *wz.source_filter(evenements)]}},
            "sort": [{wz.TIME_FIELD_5: {"order": "desc"}}]}
    try:
        hits = _chercher(evenements, body, wz.MAX_RESPONSE_BYTES)
    except wz.IndexerError as exc:
        log.warning("Wazuh 5 : dernier événement non lu sur %s (%s)", cfg.endpoint.label, exc.reason)
        return False
    return any(isinstance(h.get("_source"), dict) and wz.from_source(h["_source"], cfg.source, "5", cfg.groupes_exclus)
               for h in hits)


def _correspondances(db: DbSession, t: Tenant, cfg: wz.IndexerConfig) -> None:
    """Catalogue des règles (ADR-0040, ADR-0047) : identifiant Content Manager des règles vues. Pour une règle
    standard, c'est l'identifiant porté par le finding ; pour une règle personnalisée, le finding porte l'identifiant
    de sa copie dans Security Analytics, dont l'indexeur donne la correspondance. Sans le droit de la lire, la colonne
    reste vide : le réglage des règles la relit de son côté."""
    manquantes = db.scalars(select(RegleClient).where(RegleClient.tenant_id == t.id, RegleClient.espace.is_not(None),
                                                      RegleClient.cm_id.is_(None)).limit(50)).all()
    autres = []
    for r in manquantes:
        if r.espace == "standard":
            r.cm_id = r.rule_id
        else:
            autres.append(r)
    if not autres:
        return
    from . import wazuh_regles5 as w5
    s = w5.Session(wa.ApiConfig(endpoint=cfg.endpoint, username=cfg.username, password=cfg.password,
                                tls_verify=cfg.tls_verify, ca_pem=cfg.ca_pem, allow_loopback=cfg.allow_loopback))
    try:
        lues = w5.lire(s, [r.rule_id for r in autres])
    except (wa.ApiError, w5.Refus) as exc:
        log.info("Wazuh 5 : correspondance des règles personnalisées non lue pour %s (%s)", t.key, getattr(exc, "reason", "refus"))
        return
    finally:
        s.close()
    for r in autres:
        if r.rule_id in lues:
            r.cm_id = str(lues[r.rule_id]["id"])[:64]


def _envoyer(session_factory, settings: Settings, notification_ids: list[str]) -> None:
    """Notifications inscrites par l'ingestion, envoyées après la transaction (ADR-0041) ; en mode worker, la tâche
    d'envoi relève la boîte d'envoi (ADR-0043)."""
    ids = immediat(settings, notification_ids)
    if ids:
        send_pending(session_factory, settings, ids)


def relever_tous(session_factory, settings: Settings, box, arret: threading.Event | None = None) -> int:
    """Tous les clients dont la lecture des findings est activée (tâche de fond). Renvoie le nombre de clients lus."""
    with portee.session_systeme(session_factory, "lecture des alertes de Wazuh 5") as db:
        ids = [i for i, in db.execute(select(Tenant.id).where(Tenant.wazuh5_ingestion.is_(True)).order_by(Tenant.key))]
    faits = 0
    for tid in ids:
        if arret is not None and arret.is_set():
            break
        try:
            if "erreur" not in relever_client(session_factory, settings, box, tid, arret):
                faits += 1
        except Exception:  # noqa: BLE001 - un client en échec n'arrête pas les autres
            log.exception("Wazuh 5 : lecture des findings interrompue")
    return faits


def etat(t: Tenant) -> dict:
    """État de la réception pour l'Admin et le manager d'équipe : jamais d'identifiant ni de contenu."""
    return {"active": bool(t.wazuh5_ingestion), "curseur": rfc3339(t.wazuh5_curseur), "lu_le": rfc3339(t.wazuh5_lu_at),
            "erreur": t.wazuh5_erreur, "en_reprise": bool(t.wazuh5_reprise)}
