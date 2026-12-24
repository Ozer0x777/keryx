"""Rattrapage des alertes de Wazuh 4.x : Keryx relit les alertes dans l'indexeur du client et ingère celles que l'envoi
par le manager n'a pas apportées (ADR-0049).

[PDIS IV.2.1.w contenu du ticket ; IV.2.1.aa contexte rattaché ; IV.2.1.bb registre par client ; IV.3.8.g cloisonnement ;
IV.3.9.c journalisation] En Wazuh 4, les alertes arrivent par le script `custom-keryx.py`, lancé par le manager pour
chaque alerte. Cette chaîne peut en perdre : arriéré du manager perdu à son redémarrage, file sur disque du script
pleine, panne de Keryx plus longue que cette file. Toutes ces alertes sont pourtant dans `wazuh-alerts-*`, dans
l'indexeur du client. La tâche de fond `rattrapage-wazuh4` les y relit, avec le moteur de la lecture des findings de
Wazuh 5 (keryx/lecture_indexeur.py) : curseur par client, fenêtre relue, reprise exacte, cloisonnement.

- Aucun doublon. Une alerte se reconnaît à son identifiant (champ `id`) et au manager qui l'a écrite (nom, cluster,
  nœud), que l'envoi et le document de l'indexeur portent à l'identique. L'ingestion fait ce contrôle sous le verrou
  du client : l'ordre d'arrivée (envoi puis relecture, ou l'inverse) ne compte pas. Une alerte écartée par un réglage
  est connue aussi.
- Délai de grâce. Seules les alertes plus vieilles que KERYX_RATTRAPAGE_W4_DELAI_S sont relues : l'envoi normal
  arrive d'abord. Une alerte ingérée ici est donc une alerte que l'envoi n'a pas apportée à temps : elle porte l'acteur
  `wazuh4:rattrapage` et elle est comptée par client. Un compteur qui monte dit que la chaîne d'envoi a un problème.
- Même seuil de niveau que l'envoi (KERYX_MIN_RULE_LEVEL). Un battement de cœur n'est jamais rattrapé : relu en
  retard, il masquerait une chaîne muette (ADR-0032).
- Actif par défaut pour un client en Wazuh 4 dont l'indexeur est réglé ; rien d'antérieur au premier passage n'est
  relu. Un Admin peut le couper, client par client. Un client en Wazuh 5 n'est pas concerné.
"""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta

from sqlalchemy import select

from . import alerte_wazuh, audit, lecture_indexeur, portee
from . import wazuh_context as wz
from .config import Settings
from .ids import as_utc, rfc3339, utcnow
from .ingest import IngestResult, deja_connues, ingest_alert
from .lecture_indexeur import Refus
from .models import Tenant

log = logging.getLogger("keryx.rattrapage")

ACTEUR = "wazuh4:rattrapage"
RATTRAPEES = ("created", "merged", "ecartee")      # issues d'une ingestion qui a apporté une alerte de plus
HEURES_GARDEES = 25
# Champs gardés d'une alerte trop volumineuse pour être lue en entier (le reste est dans l'indexeur du client).
CHAMPS_REDUITS = ["timestamp", "@timestamp", "id", "rule", "agent", "manager", "cluster", "decoder", "location",
                  "data.srcip", "data.srcport", "data.dstip", "data.dstport", "data.srcuser", "data.dstuser",
                  "data.protocol", "data.url", "data.status"]


def concerne(t: Tenant) -> bool:
    """Le rattrapage vaut pour un client en Wazuh 4 dont l'indexeur est réglé (adresse et compte de lecture)."""
    return wz.version_wazuh(t) == "4" and wz.context_configured(t)


def configuration(db, settings: Settings, box, t: Tenant) -> wz.IndexerConfig:
    """Accès à l'indexeur du client pour relire ses alertes 4.x, ou Refus. Refusé quand un autre client peut lire les
    mêmes index sans source distincte pour chacun, ou quand la source ne borne rien en Wazuh 4 [PDIS IV.3.8.g]."""
    if not wz.context_configured(t):
        raise Refus("L'indexeur Wazuh de ce client n'est pas réglé (adresse et compte de lecture).", "non_configure")
    if wz.source_conflict(db, t) is not None:
        raise Refus("Un autre client peut lire les mêmes index sans source Wazuh distincte pour chacun : le rattrapage "
                    "des alertes est refusé tant qu'un Admin n'a pas réglé la source (manager ou cluster) de ces "
                    "clients.", "source_manquante")
    try:
        cfg = lecture_indexeur.acces_indexeur(settings, box, t, time_field=settings.wazuh_time_field,
                                              index_pattern=t.wazuh_index_pattern or wz.DEFAULT_INDEX_PATTERN)
        return wz.pour_version(cfg, "4")
    except wz.ConfigError as exc:
        raise Refus(f"Réglage de l'indexeur refusé : {exc}", "reglage_refuse") from None


def _heure(quand: datetime) -> str:
    return as_utc(quand).strftime("%Y-%m-%dT%H")


def compter(t: Tenant, n: int = 1, quand: datetime | None = None) -> None:
    """Ajoute `n` alertes rattrapées au compteur du client, par heure ; les heures de plus d'un jour sont oubliées."""
    quand = quand or utcnow()
    limite = _heure(quand - timedelta(hours=HEURES_GARDEES))
    compteurs = {h: c for h, c in (t.rattrapage_compteurs or {}).items() if isinstance(h, str) and h > limite}
    compteurs[_heure(quand)] = int(compteurs.get(_heure(quand), 0)) + n
    t.rattrapage_compteurs = compteurs          # nouvel objet : la colonne JSON est réécrite
    t.rattrapage_total = int(t.rattrapage_total or 0) + n


def rattrapees_24h(t: Tenant, maintenant: datetime | None = None) -> int:
    """Alertes rattrapées depuis vingt-quatre heures, à l'heure près (les compteurs sont tenus par heure)."""
    limite = _heure((maintenant or utcnow()) - timedelta(hours=24))
    return sum(int(c) for h, c in (t.rattrapage_compteurs or {}).items() if isinstance(h, str) and h >= limite)


class VoieRattrapage(lecture_indexeur.Voie):
    nom, motif, prefixe, acteur = "Rattrapage Wazuh 4", "rattrapage des alertes de Wazuh 4", "rattrapage", ACTEUR
    objet, un, des = "alerte", "Une alerte", "des alertes"
    actions = {"echec": "rattrapage.lecture_echec", "retablie": "rattrapage.lecture_retablie",
               "rejete": "rattrapage.alerte_rejetee", "abandonne": "rattrapage.alerte_abandonnee",
               "hors_source": "rattrapage.alertes_hors_source"}
    champs_reduits = CHAMPS_REDUITS
    logger = log

    def active(self, t: Tenant) -> bool:
        return bool(t.rattrapage_actif) and concerne(t)

    def configuration(self, db, settings, box, t):
        return configuration(db, settings, box, t)

    def fenetre_s(self, settings):
        return settings.rattrapage_fenetre_s

    def max_par_passage(self, settings):
        return settings.rattrapage_max_par_passage

    def filtres(self, cfg, settings):
        # Même seuil que l'ingestion d'une alerte envoyée : en dessous, elle n'ouvre pas de ticket et n'est pas gardée.
        return [{"range": {"rule.level": {"gte": int(settings.min_rule_level)}}}]

    def jusqua(self, settings, maintenant):
        return maintenant - timedelta(seconds=settings.rattrapage_delai_s)

    def plancher(self, t):
        return t.rattrapage_depuis

    def debut(self, db, t, maintenant):
        # Rien d'antérieur n'est relu : ni l'historique de l'indexeur à la mise à jour, ni ce qui a précédé une
        # réactivation par l'Admin.
        t.rattrapage_depuis = maintenant
        audit.record(db, "keryx", "rattrapage.debut", "tenant", t.key, t.id, {"depuis": rfc3339(maintenant)})

    def document(self, h: dict) -> dict:
        """L'alerte telle que le manager l'a écrite : le `_source` du document (Filebeat y ajoute quelques champs)."""
        src = h.get("_source")
        return {**src, "keryx_tronque": True} if h.get("_tronque") else src

    def connus(self, session_factory, tenant_id, hits) -> set:
        cles = {h["_id"]: alerte_wazuh.cle_4(h.get("_source")) for h in hits if isinstance(h.get("_id"), str)}
        with portee.session_systeme(session_factory, self.motif) as db:
            deja = deja_connues(db, tenant_id, list(cles.values()))
            db.rollback()
        return {ident for ident, cle in cles.items() if cle in deja}

    def ingerer(self, db, settings, t, doc) -> IngestResult:
        a = alerte_wazuh.lire(doc)
        if a.format != alerte_wazuh.FORMAT_4:
            raise alerte_wazuh.AlertRejected("Le document n'est pas une alerte de Wazuh 4.x.")
        if a.battement:
            return IngestResult("battement", None)      # jamais noté : un battement relu en retard ne prouve rien
        if not a.wazuh_id:
            # Sans identifiant, rien ne dirait à la relecture suivante que l'alerte est déjà là.
            raise alerte_wazuh.AlertRejected("Alerte sans identifiant (champ id) : elle ne peut pas être dédoublonnée.")
        return ingest_alert(db, settings, t, doc, actor=ACTEUR)

    def apres_ingestion(self, t, res) -> None:
        if res.status in RATTRAPEES:
            compter(t)

    def compte_rendu(self, db, t, bilan) -> None:
        rattrapees = sum(bilan.get(s, 0) for s in RATTRAPEES)
        if rattrapees:
            # Le signal que la chaîne d'envoi a un problème : ces alertes n'étaient pas arrivées après le délai de grâce.
            audit.record(db, "keryx", "rattrapage.alertes", "tenant", t.key, t.id,
                         {"rattrapees": rattrapees, "tickets": bilan.get("created", 0),
                          "occurrences": bilan.get("merged", 0), "ecartees": bilan.get("ecartee", 0)})
            log.warning("Rattrapage Wazuh 4 : %d alerte(s) du client %s que l'envoi n'avait pas apportée(s)", rattrapees, t.key)


VOIE = VoieRattrapage()


def relever_client(session_factory, settings: Settings, box, tenant_id: str, arret: threading.Event | None = None) -> dict:
    """Un passage pour un client. Renvoie le compte de ce qui a été fait (`rattrapees` : alertes que l'envoi n'avait
    pas apportées), {} si le client n'est pas concerné, ou {"erreur": ...}. Ne lève pas."""
    bilan = lecture_indexeur.relever_client(VOIE, session_factory, settings, box, tenant_id, arret)
    if bilan:
        bilan["rattrapees"] = sum(bilan.get(s, 0) for s in RATTRAPEES)
    return bilan


def relever_tous(session_factory, settings: Settings, box, arret: threading.Event | None = None) -> int:
    """Tous les clients concernés dont le rattrapage n'est pas coupé (tâche de fond)."""
    with portee.session_systeme(session_factory, VOIE.motif) as db:
        ids = [t.id for t in db.scalars(select(Tenant).where(Tenant.rattrapage_actif.is_(True),
                                                             Tenant.wazuh_indexer_url.is_not(None)).order_by(Tenant.key))
               if VOIE.active(t)]
        db.rollback()
    return lecture_indexeur.relever_tous(VOIE, session_factory, settings, box, ids, arret)


def activer(db, t: Tenant, actif: bool, par: str) -> None:
    """Coupure ou reprise par un Admin, tracée. À la reprise, le rattrapage repart de maintenant : ce qui a été écrit
    pendant la coupure n'est pas relu."""
    t.rattrapage_actif = actif
    t.rattrapage_curseur = t.rattrapage_depuis = t.rattrapage_reprise = t.rattrapage_erreur = t.rattrapage_lu_at = None
    audit.record(db, par, "rattrapage.reprise" if actif else "rattrapage.coupure", "tenant", t.key, t.id, {})
    if not actif:
        log.warning("Rattrapage Wazuh 4 coupé pour le client %s par %s : une alerte perdue par l'envoi n'est plus relue", t.key, par)


def etat(t: Tenant, settings: Settings | None = None) -> dict:
    """État du rattrapage pour l'Admin et le manager d'équipe : jamais d'identifiant ni de contenu. `concerne` : client
    en Wazuh 4 dont l'indexeur est réglé ; `active` : non coupé par un Admin."""
    ok = concerne(t)
    return {"active": bool(t.rattrapage_actif), "concerne": ok, "wazuh5": wz.version_wazuh(t) == "5",
            "depuis": rfc3339(t.rattrapage_depuis), "lu_le": rfc3339(t.rattrapage_lu_at),
            "erreur": t.rattrapage_erreur if ok and t.rattrapage_actif else None, "en_reprise": bool(t.rattrapage_reprise),
            "rattrapees_24h": rattrapees_24h(t), "rattrapees_total": int(t.rattrapage_total or 0),
            **({"intervalle_s": settings.rattrapage_poll_s, "delai_s": settings.rattrapage_delai_s} if settings else {})}
