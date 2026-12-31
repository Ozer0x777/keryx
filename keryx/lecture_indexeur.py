"""Lecture par curseur des alertes d'un client dans son indexeur Wazuh : moteur commun (ADR-0047, ADR-0049).

[PDIS IV.2.1.w contenu du ticket ; IV.2.1.aa contexte rattaché ; IV.2.1.bb registre par client ; IV.3.8.g cloisonnement ;
IV.3.9.c journalisation] Deux lectures s'en servent, chacune décrite par une « voie » (classe Voie) :
- les findings de Wazuh 5, seule réception des alertes de cette version (keryx/wazuh_findings.py, ADR-0047) ;
- le rattrapage des alertes de Wazuh 4.x que l'envoi par le manager n'a pas apportées (keryx/wazuh_rattrapage.py,
  ADR-0049).

Ce que le moteur garantit, quelle que soit la voie :
- curseur par client, en base : la date du dernier document traité. Chaque passage relit depuis le curseur moins une
  fenêtre ; un document relu est reconnu par l'ingestion (dédoublonnage) et n'est jamais compté deux fois ;
- un passage interrompu (arrêt, panne, plafond par passage) reprend à la position exacte où il s'est arrêté ;
- un document que Keryx ne sait pas lire est compté et journalisé, jamais ignoré en silence ; un document qui fait
  échouer l'ingestion est réessayé, puis abandonné au troisième échec avec une trace ;
- cloisonnement : la voie refuse la lecture quand rien ne borne les documents du client ; la requête est bornée par la
  source du client et chaque document reçu est revérifié avant d'être rattaché au client ;
- aucune transaction ouverte pendant un appel sortant ; même connecteur que le contexte Wazuh (adresse contrôlée,
  TLS, aucune redirection, réponse bornée ; ADR-0021).
"""
from __future__ import annotations

import base64
import http.client
import json
import logging
import ssl
import threading
import time
from datetime import datetime, timedelta
from urllib.parse import quote

from . import audit, portee, sortie_http
from . import wazuh_context as wz
from .config import Settings
from .ids import as_utc, parse_timestamp_strict, rfc3339, utcnow
from .ingest import AlertRejected, IngestResult
from .models import Tenant
from .notify import immediat, send_pending

PAGES = (100, 10, 1)                    # documents par requête ; réduit quand la réponse dépasse la taille admise
MAX_REPONSE = 8 * 1024 * 1024
DELAI_REQUETE_S = 20.0
ESSAIS_MAX = 3                          # échecs de suite sur un même document avant de l'abandonner, avec une trace


class Refus(Exception):
    """La lecture n'est pas faite pour ce client : `message` est montré à l'Admin, `reason` va dans l'audit."""

    def __init__(self, message: str, reason: str):
        super().__init__(message)
        self.message, self.reason = message, reason


def acces_indexeur(settings: Settings, box, t: Tenant, **reglages) -> wz.IndexerConfig:
    """Adresse et compte de lecture de l'indexeur du client, déchiffrés. Lève wz.ConfigError (adresse refusée) ou
    Refus (compte illisible)."""
    endpoint = wz.parse_indexer_url(t.wazuh_indexer_url, settings.wazuh_allow_loopback)
    try:
        username = box.decrypt(t.wazuh_indexer_user, f"wazuh_indexer_user:{t.id}")
        password = box.decrypt(t.wazuh_indexer_password, f"wazuh_indexer_password:{t.id}")
    except Exception:  # noqa: BLE001 - clé maîtresse changée : compte indéchiffrable
        raise Refus("Le compte de lecture de l'indexer Wazuh n'est plus lisible : un Admin doit le ressaisir.",
                    "compte_illisible") from None
    return wz.IndexerConfig(endpoint=endpoint, username=username, password=password, tls_verify=t.wazuh_tls_verify,
                            ca_pem=t.wazuh_ca_pem, allow_loopback=settings.wazuh_allow_loopback,
                            source=t.wazuh_indexer_source, **reglages)


class Voie:
    """Ce qui distingue une lecture d'une autre : les colonnes du client qui gardent son état (préfixe), l'acteur des
    tickets, les actions du journal d'audit, la requête, et ce qui est fait d'un document."""

    nom = ""                # dans les journaux techniques : « Wazuh 5 », « Rattrapage Wazuh 4 »
    motif = ""              # motif de la portée système des sessions ouvertes par la lecture
    prefixe = ""            # colonnes du client : <préfixe>_curseur, _reprise, _lu_at, _erreur
    acteur = ""             # acteur des tickets, des occurrences et de leurs entrées d'audit
    objet = "finding"       # nom d'un document dans les détails d'audit
    un, des = "Un finding", "des findings"
    actions: dict = {}      # echec, retablie, rejete, abandonne, hors_source : actions du journal d'audit
    champs_reduits: list = []           # champs gardés d'un document trop volumineux pour être lu en entier
    logger = logging.getLogger("keryx.wazuh")
    tour = 0                # passages faits par ce processus : décale le premier client lu

    # -- état gardé sur le client
    def lire(self, t: Tenant, champ: str):
        return getattr(t, f"{self.prefixe}_{champ}")

    def ecrire(self, t: Tenant, champ: str, valeur) -> None:
        setattr(t, f"{self.prefixe}_{champ}", valeur)

    # -- à définir par chaque voie
    def active(self, t: Tenant) -> bool:
        raise NotImplementedError

    def configuration(self, db, settings: Settings, box, t: Tenant) -> wz.IndexerConfig:
        """Accès à l'indexeur du client, borné, ou Refus."""
        raise NotImplementedError

    def fenetre_s(self, settings: Settings) -> int:
        raise NotImplementedError

    def max_par_passage(self, settings: Settings) -> int:
        raise NotImplementedError

    def filtres(self, cfg: wz.IndexerConfig, settings: Settings) -> list[dict]:
        """Filtres propres à la voie (seuil de niveau), en plus de la date et de la source."""
        return []

    def jusqua(self, settings: Settings, maintenant: datetime) -> datetime | None:
        """Borne haute de la lecture (exclue), ou None : tout ce qui est écrit est lu."""
        return None

    def plancher(self, t: Tenant) -> datetime | None:
        """Date avant laquelle rien n'est lu, fenêtre comprise, ou None."""
        return None

    def debut(self, db, t: Tenant, maintenant: datetime) -> None:
        """Premier passage pour ce client : le curseur vient d'être posé à `maintenant`."""

    def contexte(self, t: Tenant) -> dict:
        """Ce que la fin du passage aura besoin de savoir du client, lu dans la première transaction."""
        return {}

    def document(self, h: dict) -> dict:
        """Ce qui est passé à l'ingestion, et donc conservé comme alerte brute."""
        raise NotImplementedError

    def connus(self, session_factory, tenant_id: str, hits: list[dict]) -> set:
        """Identifiants (`_id`) des documents de la page déjà reçus : ils sont comptés sans passer par l'ingestion."""
        return set()

    def ingerer(self, db, settings: Settings, t: Tenant, doc: dict) -> IngestResult:
        raise NotImplementedError

    def apres_ingestion(self, t: Tenant, res: IngestResult) -> None:
        """Dans la transaction du document, après son ingestion."""

    def avant_fin(self, cfg: wz.IndexerConfig, contexte: dict, complet: bool):
        """Appel sortant éventuel de fin de passage, hors transaction. Son résultat est passé à fin()."""
        return None

    def fin(self, db, settings: Settings, t: Tenant, cfg: wz.IndexerConfig, constat, bilan: dict) -> list[str]:
        """Dans la transaction de fin d'un passage réussi. Renvoie des identifiants de notifications à envoyer."""
        return []

    def compte_rendu(self, db, t: Tenant, bilan: dict) -> None:
        """Dans la dernière transaction du passage, qu'il ait réussi ou échoué."""


def requete(cfg: wz.IndexerConfig, depuis: datetime, filtres: list[dict], taille: int, apres: list | None,
            champs: list[str] | None = None, jusqua: datetime | None = None) -> dict:
    """Documents du client à partir de `depuis`, du plus ancien au plus récent, départagés par leur identifiant."""
    bornes = {"gte": rfc3339(depuis), "format": "strict_date_optional_time"}
    if jusqua is not None:
        bornes["lt"] = rfc3339(jusqua)
    body = {
        "size": taille, "track_total_hits": False,
        "query": {"bool": {"filter": [{"range": {cfg.time_field: bornes}}, *filtres, *wz.source_filter(cfg)]}},
        "sort": [{cfg.time_field: {"order": "asc"}}, {"_id": {"order": "asc"}}],
    }
    if champs:
        body["_source"] = champs
    if apres:
        body["search_after"] = apres
    return body


def chercher(cfg: wz.IndexerConfig, body: dict, max_octets: int = MAX_REPONSE) -> list[dict]:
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
        raise wz.IndexerError(502, "L'indexer Wazuh a répondu par une redirection : Keryx ne la suit pas.", "redirection") from None
    except sortie_http.ReponseTropGrande:
        raise wz._trop_grande() from None
    except TimeoutError as exc:
        raise wz.IndexerError(503, "L'indexer Wazuh n'a pas répondu dans le délai imparti.", "delai") from exc
    except ssl.SSLError as exc:
        raise wz.IndexerError(502, "La liaison TLS avec l'indexer Wazuh a été interrompue.", "tls") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise wz.IndexerError(503, "La liaison avec l'indexer Wazuh a été interrompue.", "liaison_interrompue") from exc
    finally:
        if sock is not None:
            sock.close()
    if status in (401, 403):
        raise wz.IndexerError(502, "L'indexer Wazuh refuse le compte de lecture configuré (identifiants, ou droit de "
                                   f"lecture sur {cfg.index_pattern}).", "authentification")
    if status != 200:
        raise wz.IndexerError(502, f"L'indexer Wazuh a répondu par une erreur ({status}).", f"statut_{status}")
    try:
        hits = json.loads(data)["hits"]["hits"]
        if not isinstance(hits, list):
            raise TypeError
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise wz.IndexerError(502, "La réponse de l'indexer Wazuh n'est pas celle d'une recherche OpenSearch.",
                              "reponse_invalide") from exc
    return [h for h in hits[: body["size"]] if isinstance(h, dict)]


def lire_page(cfg: wz.IndexerConfig, depuis: datetime, filtres: list[dict], apres: list | None,
              champs_reduits: list[str], jusqua: datetime | None = None) -> tuple[list[dict], bool]:
    """Une page de documents et « page pleine » (il peut en rester). Si la réponse dépasse la taille admise, la page
    est réduite ; un document seul trop volumineux est lu sans ses champs encombrants et marqué `_tronque`."""
    for taille in PAGES:
        try:
            hits = chercher(cfg, requete(cfg, depuis, filtres, taille, apres, jusqua=jusqua))
            return hits, len(hits) >= taille
        except wz.IndexerError as exc:
            if exc.reason != "reponse_trop_grande":
                raise
    hits = chercher(cfg, requete(cfg, depuis, filtres, 1, apres, champs_reduits, jusqua))
    for h in hits:
        h["_tronque"] = True
    return hits, bool(hits)


def date_du_document(h: dict, champ: str) -> datetime | None:
    from . import alerte_wazuh
    src = h.get("_source")
    v = src.get(champ) if isinstance(src, dict) else None
    return parse_timestamp_strict(alerte_wazuh.horodatage_iso(v)) if isinstance(v, str) else None


def _etat(db, voie: Voie, t: Tenant, erreur: str | None, reason: str | None = None) -> None:
    """Dernier échec du client ; le journal d'audit ne reçoit que les changements d'état (pas une ligne par passage)."""
    if erreur:
        if voie.lire(t, "erreur") != erreur[:300]:
            audit.record(db, "keryx", voie.actions["echec"], "tenant", t.key, t.id, {"erreur": reason or "inconnue"})
        voie.ecrire(t, "erreur", erreur[:300])
        return
    if voie.lire(t, "erreur"):
        audit.record(db, "keryx", voie.actions["retablie"], "tenant", t.key, t.id, {})
    voie.ecrire(t, "erreur", None)
    voie.ecrire(t, "lu_at", utcnow())


def relever_client(voie: Voie, session_factory, settings: Settings, box, tenant_id: str,
                   arret: threading.Event | None = None) -> dict:
    """Un passage pour un client : lit les documents depuis le curseur, les passe à l'ingestion ordinaire, avance le
    curseur. Renvoie le compte de ce qui a été fait, ou {"erreur": ...}. Ne lève pas."""
    arret = arret or threading.Event()
    log = voie.logger
    bilan = {"lus": 0, "created": 0, "merged": 0, "duplicate": 0, "ignored": 0, "ecartee": 0, "battement": 0,
             "hors_source": 0, "rejetes": 0, "abandonnes": 0}
    with portee.session_systeme(session_factory, voie.motif) as db:
        t = db.get(Tenant, tenant_id)
        if t is None or not voie.active(t):
            return {}
        cle = t.key
        try:
            cfg = voie.configuration(db, settings, box, t)
        except Refus as exc:
            _etat(db, voie, t, exc.message, exc.reason)
            db.commit()
            return {"erreur": exc.message}
        now = utcnow()
        if voie.lire(t, "curseur") is None:
            voie.ecrire(t, "curseur", now)
            voie.debut(db, t, now)
        reprise = voie.lire(t, "reprise") if isinstance(voie.lire(t, "reprise"), dict) else {}
        curseur = as_utc(voie.lire(t, "curseur"))
        depuis = parse_timestamp_strict(reprise.get("depuis")) or curseur - timedelta(seconds=voie.fenetre_s(settings))
        plancher = as_utc(voie.plancher(t))
        if plancher is not None and depuis < plancher:
            depuis = plancher
        apres = reprise.get("apres") if isinstance(reprise.get("apres"), list) else None
        contexte = voie.contexte(t)
        db.commit()
    filtres, plafond, jusqua = voie.filtres(cfg, settings), voie.max_par_passage(settings), voie.jusqua(settings, now)
    notifications: list[str] = []
    complet = False
    fin, pages = time.monotonic() + settings.lecture_budget_s, 0
    try:
        while not arret.is_set() and bilan["lus"] < plafond and time.monotonic() < fin:
            # Aucune transaction ouverte pendant l'appel sortant.
            hits, pleine = lire_page(cfg, depuis, filtres, apres, voie.champs_reduits, jusqua)
            pages += 1
            if pages == 1:         # un indexeur plus lent que le budget avance quand même : le temps compte après sa première réponse
                fin = time.monotonic() + settings.lecture_budget_s
            # Seuls les documents de la source du client sont comparés à ce qu'il a déjà reçu : un document hors source
            # passe par le contrôle de _traiter, qui l'écarte et le compte.
            dans_la_source = [h for h in hits if isinstance(h.get("_source"), dict)
                              and wz.from_source(h["_source"], cfg.source, cfg.version, cfg.groupes_exclus)]
            connus = voie.connus(session_factory, tenant_id, dans_la_source) if dans_la_source else set()
            sautee = None              # position d'un document sauté (déjà reçu), pas encore gardée en base
            for h in hits:
                if arret.is_set() or bilan["lus"] >= plafond or time.monotonic() >= fin:
                    pleine = True      # passage coupé : la suite au prochain, depuis la position de reprise
                    break
                bilan["lus"] += 1
                quand = date_du_document(h, cfg.time_field)
                if quand is not None and quand > curseur:
                    curseur = quand
                position = h.get("sort") if isinstance(h.get("sort"), list) else None
                if position is None:
                    raise wz.IndexerError(502, f"L'indexer Wazuh n'a pas renvoyé la position {voie.des}.", "reponse_invalide")
                if h.get("_id") in connus:
                    bilan["duplicate"] += 1
                    sautee = position
                else:
                    notifications += _traiter(voie, session_factory, settings, tenant_id, cfg, h, depuis, position, bilan)
                    sautee = None
                apres = position
            if sautee is not None and pleine:
                _garder_position(voie, session_factory, tenant_id, depuis, sautee)
            if not pleine:
                complet = not arret.is_set()
                break
    except wz.IndexerError as exc:
        log.warning("%s : lecture pour le client %s en échec (%s)", voie.nom, cle, exc.reason)
        with portee.session_systeme(session_factory, voie.motif) as db:
            t = db.get(Tenant, tenant_id)
            _etat(db, voie, t, exc.message, exc.reason)
            voie.compte_rendu(db, t, bilan)
            db.commit()
        _envoyer(session_factory, settings, notifications)
        return {**bilan, "erreur": exc.message}
    constat = voie.avant_fin(cfg, contexte, complet)
    with portee.session_systeme(session_factory, voie.motif) as db:
        t = db.get(Tenant, tenant_id)
        if not voie.active(t):
            return bilan           # lecture coupée par un Admin pendant le passage
        if complet:
            # Passage terminé : le curseur avance au dernier document vu, jamais au-delà de maintenant (une horloge
            # d'agent en avance ne fait pas sauter la suite), et la position de reprise est oubliée.
            voie.ecrire(t, "curseur", min(curseur, utcnow()))
            voie.ecrire(t, "reprise", None)
        _etat(db, voie, t, None)
        if bilan["hors_source"]:
            audit.record(db, "keryx", voie.actions["hors_source"], "tenant", t.key, t.id, {"ecartes": bilan["hors_source"]})
        notifications += voie.fin(db, settings, t, cfg, constat, bilan)
        voie.compte_rendu(db, t, bilan)
        db.commit()
    _envoyer(session_factory, settings, notifications)
    return bilan


def _garder_position(voie: Voie, session_factory, tenant_id: str, depuis: datetime, position: list) -> None:
    """Position de reprise après des documents sautés en fin de page (déjà reçus : aucune transaction par document)."""
    with portee.session_systeme(session_factory, voie.motif) as db:
        t = db.get(Tenant, tenant_id)
        voie.ecrire(t, "reprise", {"depuis": rfc3339(depuis), "apres": position})
        db.commit()


def _traiter(voie: Voie, session_factory, settings: Settings, tenant_id: str, cfg: wz.IndexerConfig, h: dict,
             depuis: datetime, position: list, bilan: dict) -> list[str]:
    """Un document, dans sa propre transaction : contrôle de la source, ingestion, position de reprise. Une erreur
    inattendue arrête le passage (wz.IndexerError) et sera réessayée ; au troisième échec de suite sur le même
    document, il est abandonné avec une trace au journal d'audit, pour ne pas bloquer ceux qui suivent."""
    ident = h.get("_id") if isinstance(h.get("_id"), str) else None
    src = h.get("_source")
    reprise = {"depuis": rfc3339(depuis), "apres": position}
    with portee.session_systeme(session_factory, voie.motif) as db:
        t = db.get(Tenant, tenant_id)
        notifications: list[str] = []
        try:
            if not ident or not isinstance(src, dict):
                bilan["rejetes"] += 1
            elif not wz.from_source(src, cfg.source, cfg.version, cfg.groupes_exclus):
                bilan["hors_source"] += 1      # jamais le document d'un autre client, même renvoyé par l'indexeur
            else:
                try:
                    res = voie.ingerer(db, settings, t, voie.document(h))
                except AlertRejected as exc:
                    db.rollback()
                    t = db.get(Tenant, tenant_id)
                    bilan["rejetes"] += 1
                    audit.record(db, "keryx", voie.actions["rejete"], "tenant", t.key, t.id,
                                 {voie.objet: ident[:64], "motif": str(exc)[:200]})
                else:
                    bilan[res.status] = bilan.get(res.status, 0) + 1
                    voie.apres_ingestion(t, res)
                    notifications = [n.id for n in res.notifications if n.status in ("en_attente", "sans_destinataire")]
            voie.ecrire(t, "reprise", reprise)
            db.commit()
            return notifications
        except Exception as exc:  # noqa: BLE001 - un document qui fait échouer l'ingestion ne doit ni se perdre ni tout bloquer
            db.rollback()
            t = db.get(Tenant, tenant_id)
            avant = voie.lire(t, "reprise") if isinstance(voie.lire(t, "reprise"), dict) else {}
            essais = (avant.get("essais", 0) + 1) if avant.get("echec") == ident else 1
            voie.logger.error("%s : document %s du client %s non traité (%s), essai %d", voie.nom, ident, t.key,
                              type(exc).__name__, essais)
            if essais >= ESSAIS_MAX:
                bilan["abandonnes"] += 1
                audit.record(db, "keryx", voie.actions["abandonne"], "tenant", t.key, t.id,
                             {voie.objet: (ident or "")[:64], "index": str(h.get("_index") or "")[:255],
                              "erreur": type(exc).__name__, "essais": essais})
                voie.ecrire(t, "reprise", reprise)
                db.commit()
                return []
            suite = {**{k: v for k, v in avant.items() if k in ("depuis", "apres")}, "echec": ident, "essais": essais}
            if "depuis" not in suite:
                suite["depuis"] = rfc3339(depuis)
            voie.ecrire(t, "reprise", suite)
            db.commit()
            raise wz.IndexerError(500, f"{voie.un} n'a pas pu être traité par Keryx : nouvel essai au prochain passage.",
                                  f"ingestion_{type(exc).__name__}") from exc


def _envoyer(session_factory, settings: Settings, notification_ids: list[str]) -> None:
    """Notifications inscrites par l'ingestion, envoyées après la transaction (ADR-0041) ; en mode worker, la tâche
    d'envoi relève la boîte d'envoi (ADR-0043)."""
    ids = immediat(settings, notification_ids)
    if ids:
        send_pending(session_factory, settings, ids)


def relever_tous(voie: Voie, session_factory, settings: Settings, box, ids: list[str],
                 arret: threading.Event | None = None) -> int:
    """Les clients désignés, l'un après l'autre (tâche de fond). Renvoie le nombre de clients lus sans erreur. Le premier
    lu change à chaque passage : un client lent ne retarde pas toujours les mêmes (ADR-0048, section 23)."""
    faits = 0
    depart = voie.tour % len(ids) if ids else 0
    voie.tour += 1
    for tid in ids[depart:] + ids[:depart]:
        if arret is not None and arret.is_set():
            break
        try:
            bilan = relever_client(voie, session_factory, settings, box, tid, arret)
            if bilan and "erreur" not in bilan:
                faits += 1
        except Exception:  # noqa: BLE001 - un client en échec n'arrête pas les autres
            voie.logger.exception("%s : lecture interrompue", voie.nom)
    return faits
