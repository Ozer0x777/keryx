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

Le moteur de lecture (curseur, fenêtre, reprise, abandon, cloisonnement) est commun avec le rattrapage des alertes de
Wazuh 4.x : keryx/lecture_indexeur.py (ADR-0049). Ce module n'en garde que ce qui est propre à Wazuh 5.

Forme des findings et comportement de l'indexeur relevés le 23/12/2026 sur `wazuh/wazuh-indexer:5.0.0`.
"""
from __future__ import annotations

import logging
import threading
from dataclasses import replace

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import alerte_wazuh, astreinte, lecture_indexeur
from . import wazuh_agents as wa
from . import wazuh_context as wz
from .config import Settings
from .ids import rfc3339
from .ingest import IngestResult, ingest_alert
from .lecture_indexeur import ESSAIS_MAX, MAX_REPONSE, PAGES, Refus, acces_indexeur, chercher  # noqa: F401
from .models import RegleClient, Tenant
from .severity import NIVEAUX_WAZUH5

log = logging.getLogger("keryx.wazuh5")

ACTEUR = "wazuh5:indexeur"
# Champs gardés d'un finding trop volumineux pour être lu en entier (le reste est dans l'indexeur du client).
CHAMPS_REDUITS = ["@timestamp", "wazuh", "event.doc_id", "event.index", "event.action", "event.category", "event.outcome",
                  "source.ip", "destination.ip", "user.name", "user.target.name", "process.name", "file.path", "host.name"]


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
        return wz.pour_version(acces_indexeur(settings, box, t), "5", wz.FINDINGS_PATTERN, wz.groupes_des_autres(db, t))
    except wz.ConfigError as exc:
        raise Refus(f"Réglage de l'indexeur refusé : {exc}", "reglage_refuse") from None


class VoieFindings(lecture_indexeur.Voie):
    """Findings de Wazuh 5 : seule réception des alertes de cette version, activée par l'Admin (ADR-0047)."""

    nom, motif, prefixe, acteur = "Wazuh 5", "lecture des alertes de Wazuh 5", "wazuh5", ACTEUR
    objet, un, des = "finding", "Un finding", "des findings"
    actions = {"echec": "wazuh5.lecture_echec", "retablie": "wazuh5.lecture_retablie", "rejete": "wazuh5.finding_rejete",
               "abandonne": "wazuh5.finding_abandonne", "hors_source": "wazuh5.findings_hors_source"}
    champs_reduits = CHAMPS_REDUITS
    logger = log

    def active(self, t: Tenant) -> bool:
        return bool(t.wazuh5_ingestion)

    def configuration(self, db, settings, box, t):
        return configuration(db, settings, box, t)

    def fenetre_s(self, settings):
        return settings.wazuh5_fenetre_s

    def max_par_passage(self, settings):
        return settings.wazuh5_max_par_passage

    def filtres(self, cfg, settings):
        return [{"terms": {"wazuh.rule.level": niveaux_admis(settings)}}]

    def contexte(self, t):
        return {"battement": bool(t.battement_active), "periode": int(t.battement_periode_min or 5)}

    def document(self, h: dict) -> dict:
        """Ce que Keryx conserve d'un finding : le résultat de recherche tel qu'il a été lu, sans les champs de tri."""
        doc = {"_index": str(h.get("_index") or "")[:255], "_id": h.get("_id"), "_source": h.get("_source")}
        if h.get("_tronque"):
            doc["_tronque"] = True
        return doc

    def ingerer(self, db, settings, t, doc) -> IngestResult:
        alerte_wazuh.lire(doc)
        return ingest_alert(db, settings, t, doc, actor=ACTEUR)

    def avant_fin(self, cfg, contexte, complet):
        return _evenement_recent(cfg, contexte["periode"]) if complet and contexte["battement"] else False

    def fin(self, db, settings, t, cfg, constat, bilan) -> list[str]:
        notifications = []
        if constat:
            # Battement de cœur en Wazuh 5 (ADR-0047) : l'indexeur a répondu et un événement de la source du client
            # y a été écrit dans la période.
            notifications = [n.id for n in astreinte.receive_heartbeat(db, settings, t, f"indexeur:{cfg.endpoint.label}")
                             if n.status in ("en_attente", "sans_destinataire")]
        _correspondances(db, t, cfg)
        return notifications


VOIE = VoieFindings()


def relever_client(session_factory, settings: Settings, box, tenant_id: str, arret: threading.Event | None = None) -> dict:
    """Un passage pour un client : lit les findings depuis le curseur, les passe à l'ingestion ordinaire, avance le
    curseur. Renvoie le compte de ce qui a été fait, ou {"erreur": ...}. Ne lève pas."""
    return lecture_indexeur.relever_client(VOIE, session_factory, settings, box, tenant_id, arret)


def _evenement_recent(cfg: wz.IndexerConfig, minutes: int) -> bool:
    """Un événement de la source du client a-t-il été écrit dans l'indexeur depuis `minutes` ? Faux en cas d'échec."""
    evenements = replace(cfg, index_pattern=wz.EVENTS_PATTERN)
    body = {"size": 1, "track_total_hits": False, "_source": [wz.TIME_FIELD_5, "wazuh.cluster.name", "wazuh.agent.groups"],
            "query": {"bool": {"filter": [{"range": {wz.TIME_FIELD_5: {"gte": f"now-{max(1, minutes)}m"}}},
                                          *wz.source_filter(evenements)]}},
            "sort": [{wz.TIME_FIELD_5: {"order": "desc"}}]}
    try:
        hits = chercher(evenements, body, wz.MAX_RESPONSE_BYTES)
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


def relever_tous(session_factory, settings: Settings, box, arret: threading.Event | None = None) -> int:
    """Tous les clients dont la lecture des findings est activée (tâche de fond). Renvoie le nombre de clients lus."""
    from . import portee
    with portee.session_systeme(session_factory, VOIE.motif) as db:
        ids = [i for i, in db.execute(select(Tenant.id).where(Tenant.wazuh5_ingestion.is_(True)).order_by(Tenant.key))]
    return lecture_indexeur.relever_tous(VOIE, session_factory, settings, box, ids, arret)


def etat(t: Tenant) -> dict:
    """État de la réception pour l'Admin et le manager d'équipe : jamais d'identifiant ni de contenu."""
    return {"active": bool(t.wazuh5_ingestion), "curseur": rfc3339(t.wazuh5_curseur), "lu_le": rfc3339(t.wazuh5_lu_at),
            "erreur": t.wazuh5_erreur, "en_reprise": bool(t.wazuh5_reprise)}
