"""Ingestion des alertes Wazuh : POST /api/v1/ingest/wazuh et .../wazuh/lot, authentifiée par la clé d'API du client.

La clé est vérifiée avant de lire le corps ; l'alerte devient un ticket pré-rempli ou se rattache à un ticket ouvert
(keryx/ingest.py). Les notifications sont inscrites par la transaction et envoyées après elle (ADR-0041, ADR-0043).
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass

from fastapi import Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from starlette.background import BackgroundTask

from . import alerte_wazuh, audit, limites, portee, security, serveurs
from .debit import RateLimiter
from .ids import utcnow
from .ingest import AlertRejected, criticite_de, ingest_alert
from .models import ApiKey, ServeurPartage, Tenant
from .notify import immediat as notify_immediat
from .notify import send_pending
from .reglages import CRITICITES_PROTEGEES

log = logging.getLogger("keryx")
LOT_MAX = 100


@dataclass(frozen=True)
class Source:
    """Ce que désigne la clé d'ingestion : un client, ou un serveur Wazuh partagé entre plusieurs (ADR-0056)."""
    nom: str
    tenant_id: str | None = None
    serveur_id: str | None = None

    @property
    def cle(self) -> str:
        """Clé des limites de débit : celle du client, ou celle du serveur partagé."""
        return self.tenant_id or f"serveur:{self.serveur_id}"


def _reject_constant(name: str):
    raise ValueError(f"constante JSON interdite : {name}")


def register(app, ctx) -> None:
    settings, SessionLocal, commit, client_ip = ctx.settings, ctx.SessionLocal, ctx.commit, ctx.client_ip
    ingest_fail_limiter = ctx.limiter("ingest_fail", 20, 60)
    client_limiter = ctx.limiter("ingest_client", settings.ingest_client_limit, 60)
    reserve_limiter = ctx.limiter("ingest_reserve", settings.ingest_reserve, 60)
    # Compté par processus : avec plusieurs processus uvicorn, chacun a sa part.
    budget = limites.Budget(-(-settings.ingest_instance_limit // settings.api_processus))
    # Refus déjà prononcés, comptés par processus : au-delà, le corps n'est plus lu. Sans cette borne, une clé volée
    # ferait lire et décoder à Keryx autant d'alertes qu'elle en envoie.
    refus = RateLimiter(2 * settings.ingest_client_limit_max, 60)

    def trop(detail: str = "Débit d'ingestion dépassé pour ce client.") -> HTTPException:
        return HTTPException(429, detail, headers={"Retry-After": "30"})

    def _auth_ingest_key(authorization: str | None, ip: str) -> Source:
        db = portee.session_systeme(SessionLocal, "authentification de la clé d'ingestion")
        try:
            key = None
            if authorization and authorization.startswith("Bearer ") and len(authorization) < 200:
                empreinte = security.sha256(authorization[7:].strip())
                key = (db.scalars(select(ApiKey).where(ApiKey.key_hash == empreinte)).first()
                       or db.scalars(select(ServeurPartage).where(ServeurPartage.key_hash == empreinte)).first())
            if key is None or key.revoked:
                # Limite AVANT d'écrire dans l'audit : un inconnu ne peut pas remplir le journal.
                if ingest_fail_limiter.allow(ip, db):
                    audit.record(db, "anonyme", "ingest.rejected_key", None, None, None, {"ip": ip})
                    commit(db)
                    raise HTTPException(401, "Clé d'API invalide.")
                raise HTTPException(429, "Trop de tentatives, réessayez plus tard.")
            source = (Source(key.name, serveur_id=key.id) if isinstance(key, ServeurPartage)
                      else Source(key.name, tenant_id=key.tenant_id))
            if refus.atteint(source.cle):
                raise trop()
            key.last_used_at = utcnow()
            db.commit()
            return source
        finally:
            db.close()

    def _decoder(raw: bytes):
        """(valeur, vrai) ou (None, faux) si le corps n'est pas du JSON."""
        try:
            return json.loads(raw, parse_constant=_reject_constant), True
        except (ValueError, UnicodeDecodeError, RecursionError):
            return None, False

    def _une(db, source: Source, alert, valide: bool) -> tuple[int, dict, list[str]]:
        """Une alerte, dans sa transaction : (code HTTP, réponse, notifications à envoyer après elle)."""
        if source.tenant_id:
            return _pour_client(db, source.tenant_id, source, alert, valide)
        return _du_serveur(db, source, alert, valide)

    def _du_serveur(db, source: Source, alert, valide: bool) -> tuple[int, dict, list[str]]:
        """Serveur partagé : le client se déduit de l'agent, sans jamais être deviné (keryx/serveurs.py). Ce qui n'est à
        aucun client en particulier compte dans le débit du serveur."""
        serveur = db.get(ServeurPartage, source.serveur_id)
        a = None
        if valide:
            try:
                a = alerte_wazuh.lire(alert)
            except AlertRejected as exc:
                refuse = HTTPException(422, str(exc))
        else:
            refuse = HTTPException(400, "Le corps n'est pas un JSON valide.")
        crit = criticite_de(settings, a) if a and not a.battement else None
        if crit is not None:
            client, raison = serveurs.client_de(db, serveur, a, utcnow())
            if client is not None:
                # Les refus d'un client ne ferment pas la clé aux autres : comptés et regardés client par client.
                if refus.atteint(client.id):
                    raise trop()
                if serveurs.deja_recue(db, serveur, a, sauf=client.id):
                    return 200, {"status": "duplicate"}, []
                return _pour_client(db, client.id, source, alert, True)
        if not (client_limiter.allow(source.cle, db) and budget.admet(source.cle)) and not (
                a and (a.battement or crit in CRITICITES_PROTEGEES) and reserve_limiter.allow(source.cle, db)):
            refus.noter(source.cle)
            raise trop("Débit d'ingestion dépassé pour ce serveur.")
        if a is None:
            raise refuse
        clients = serveurs.tous_les_clients(db, serveur.api_url)
        if not clients:
            # Adresse de l'API changée chez les clients : 503, l'alerte reste dans la file du manager.
            raise HTTPException(503, "Aucun client n'est relié à ce serveur Wazuh.", headers={"Retry-After": "300"})
        if a.battement:
            # La chaîne d'envoi est commune : son battement vaut pour chaque client du serveur.
            notifs = [n for t in clients for n in ingest_alert(db, settings, t, alert, actor=f"wazuh:{source.nom}").notifications]
            ids = notify_immediat(settings, [n.id for n in notifs])
            commit(db)
            return 202, {"status": "battement"}, ids
        if crit is None:
            return 202, {"status": "ignored", "reason": "niveau sous le threshold"}, []
        if not a.rule_id:
            raise HTTPException(422, "rule.id vide.")
        statut = serveurs.garder(db, serveur.id, a, alert, crit, raison)
        commit(db)
        return (200 if statut == "duplicate" else 202), {"status": statut}, []

    def _pour_client(db, tenant_id: str, source: Source, alert, valide: bool) -> tuple[int, dict, list[str]]:
        tenant = db.get(Tenant, tenant_id)
        # Un corps illisible compte aussi dans le débit du client.
        sous_sa_limite = client_limiter.allow(tenant_id, db, limites.limite(settings, tenant))
        if not (sous_sa_limite and budget.admet(tenant_id)) and not (
                valide and limites.prioritaire(settings, tenant, alert) and reserve_limiter.allow(tenant_id, db)):
            refus.noter(tenant_id)
            limites.noter_refus(db, tenant_id, instance=sous_sa_limite)
            raise trop()
        if not valide:
            raise HTTPException(400, "Le corps n'est pas un JSON valide.")
        try:
            result = ingest_alert(db, settings, tenant, alert, actor=f"wazuh:{source.nom}")
        except AlertRejected as exc:
            db.rollback()
            raise HTTPException(422, str(exc))
        # Toutes les notifications : celles sans destinataire déclenchent aussi le moyen secondaire (PDIS IV.2.3.b).
        # Mode worker : rien n'est envoyé par l'API, le worker relève la boîte d'envoi (ADR-0043).
        notif_ids = notify_immediat(settings, [n.id for n in result.notifications
                                               if n.status in ("en_attente", "sans_destinataire")])
        commit(db)
        if result.status == "ignored":
            return 202, {"status": "ignored", "reason": result.reason}, []
        if result.status == "ecartee":
            # Exception appliquée par Keryx (ADR-0040, lot 6) : alerte gardée, rattachée au réglage, sans ticket.
            return 202, {"status": "ecartee", "reglage": result.reason}, []
        if result.status == "battement":
            return 202, {"status": "battement"}, notif_ids
        return (201 if result.status == "created" else 200,
                {"status": result.status, "ticket": result.ticket.ref, "occurrences": result.ticket.occurrences}, notif_ids)

    def _envoi(notif_ids: list[str]) -> BackgroundTask | None:
        return BackgroundTask(send_pending, SessionLocal, settings, notif_ids) if notif_ids else None

    def _ingest_sync(raw: bytes, source: Source) -> JSONResponse:
        alert, valide = _decoder(raw)
        db = portee.session_systeme(SessionLocal, "ingestion")
        try:
            code, contenu, notif_ids = _une(db, source, alert, valide)
            return JSONResponse(contenu, status_code=code, background=_envoi(notif_ids))
        finally:
            db.close()

    def _ingest_lot_sync(raw: bytes, source: Source) -> JSONResponse:
        corps, valide = _decoder(raw)
        alertes = corps.get("alertes") if isinstance(corps, dict) else None
        if not valide or not isinstance(alertes, list):
            raise HTTPException(400, "Corps attendu : {\"alertes\": [...]}.")
        if not 1 <= len(alertes) <= LOT_MAX:
            raise HTTPException(422, f"Un lot porte de 1 à {LOT_MAX} alertes.")
        resultats, notif_ids = [], []
        db = portee.session_systeme(SessionLocal, "ingestion par lots")
        try:
            for alerte in alertes:
                # Une transaction par alerte : le verrou du client reste court et une alerte refusée n'annule pas les autres.
                try:
                    if len(raw) > settings.max_alert_bytes and len(json.dumps(alerte)) > settings.max_alert_bytes:
                        raise HTTPException(413, "Alerte trop volumineuse.")
                    code, contenu, ids = _une(db, source, alerte, True)
                    notif_ids += ids
                except HTTPException as exc:
                    code, contenu = exc.status_code, {"status": "refusee", "detail": exc.detail}
                except (OperationalError, PoolTimeoutError):
                    raise      # base indisponible : 503 pour tout le lot ; au renvoi, les alertes déjà prises sont des doublons
                except Exception:  # noqa: BLE001 - une alerte qui fait échouer Keryx ne bloque pas les suivantes
                    db.rollback()
                    log.exception("Erreur interne sur une alerte d'un lot")
                    code, contenu = 500, {"status": "refusee", "detail": "Erreur interne."}
                resultats.append({"code": code, **contenu})
        finally:
            db.close()
        limite_atteinte = any(r["code"] == 429 for r in resultats)
        return JSONResponse({"resultats": resultats}, background=_envoi(notif_ids),
                            headers={"Retry-After": "30"} if limite_atteinte else None)

    async def _recevoir(request: Request, authorization: str | None, maximum: int, trop_gros: str) -> tuple[bytes, Source]:
        """Authentification avant de lire le corps ; accès base hors de la boucle d'événements."""
        source = await run_in_threadpool(_auth_ingest_key, authorization, client_ip(request))
        declared = request.headers.get("content-length")
        if declared and (not declared.isdigit() or int(declared) > maximum):
            raise HTTPException(413, trop_gros)
        raw = bytearray()
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > maximum:
                raise HTTPException(413, trop_gros)
        return bytes(raw), source

    @app.post("/api/v1/ingest/wazuh")
    async def ingest(request: Request, authorization: str | None = Header(default=None)):
        recu = await _recevoir(request, authorization, settings.max_alert_bytes, "Alerte trop volumineuse.")
        return await run_in_threadpool(_ingest_sync, *recu)

    @app.post("/api/v1/ingest/wazuh/lot")
    async def ingest_lot(request: Request, authorization: str | None = Header(default=None)):
        """Jusqu'à 100 alertes en un envoi (ADR-0048, lot 7). La réponse 200 donne un résultat par alerte, dans l'ordre
        reçu, avec le code qu'aurait rendu l'envoi seul. Chaque alerte compte dans le débit du client."""
        recu = await _recevoir(request, authorization, settings.max_body_bytes, "Lot trop volumineux.")
        return await run_in_threadpool(_ingest_lot_sync, *recu)
