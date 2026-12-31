"""Ingestion des alertes Wazuh : POST /api/v1/ingest/wazuh et .../wazuh/lot, authentifiée par la clé d'API du client.

La clé est vérifiée avant de lire le corps ; l'alerte devient un ticket pré-rempli ou se rattache à un ticket ouvert
(keryx/ingest.py). Les notifications sont inscrites par la transaction et envoyées après elle (ADR-0041, ADR-0043).
"""
from __future__ import annotations

import json
import logging

from fastapi import Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from starlette.background import BackgroundTask

from . import audit, limites, portee, security
from .debit import RateLimiter
from .ids import utcnow
from .ingest import AlertRejected, ingest_alert
from .models import ApiKey, Tenant
from .notify import immediat as notify_immediat
from .notify import send_pending

log = logging.getLogger("keryx")
LOT_MAX = 100


def _reject_constant(name: str):
    raise ValueError(f"constante JSON interdite : {name}")


def register(app, ctx) -> None:
    settings, SessionLocal, commit, client_ip = ctx.settings, ctx.SessionLocal, ctx.commit, ctx.client_ip
    ingest_fail_limiter = ctx.limiter("ingest_fail", 20, 60)
    client_limiter = ctx.limiter("ingest_client", settings.ingest_client_limit, 60)
    reserve_limiter = ctx.limiter("ingest_reserve", settings.ingest_reserve, 60)
    # Refus déjà prononcés, comptés par processus : au-delà, le corps n'est plus lu. Sans cette borne, une clé volée
    # ferait lire et décoder à Keryx autant d'alertes qu'elle en envoie.
    refus = RateLimiter(2 * settings.ingest_client_limit_max, 60)

    def trop(detail: str = "Débit d'ingestion dépassé pour ce client.") -> HTTPException:
        return HTTPException(429, detail, headers={"Retry-After": "30"})

    def _auth_ingest_key(authorization: str | None, ip: str) -> tuple[str, str, str]:
        db = portee.session_systeme(SessionLocal, "authentification de la clé d'ingestion")
        try:
            key = None
            if authorization and authorization.startswith("Bearer ") and len(authorization) < 200:
                key = db.scalars(select(ApiKey).where(
                    ApiKey.key_hash == security.sha256(authorization[7:].strip()))).first()
            if key is None or key.revoked:
                # Limite AVANT d'écrire dans l'audit : un inconnu ne peut pas remplir le journal.
                if ingest_fail_limiter.allow(ip, db):
                    audit.record(db, "anonyme", "ingest.rejected_key", None, None, None, {"ip": ip})
                    commit(db)
                    raise HTTPException(401, "Clé d'API invalide.")
                raise HTTPException(429, "Trop de tentatives, réessayez plus tard.")
            if refus.atteint(key.tenant_id):
                raise trop()
            key.last_used_at = utcnow()
            db.commit()
            return key.id, key.tenant_id, key.name
        finally:
            db.close()

    def _decoder(raw: bytes):
        """(valeur, vrai) ou (None, faux) si le corps n'est pas du JSON."""
        try:
            return json.loads(raw, parse_constant=_reject_constant), True
        except (ValueError, UnicodeDecodeError, RecursionError):
            return None, False

    def _une(db, tenant_id: str, key_name: str, alert, valide: bool) -> tuple[int, dict, list[str]]:
        """Une alerte, dans sa transaction : (code HTTP, réponse, notifications à envoyer après elle)."""
        tenant = db.get(Tenant, tenant_id)
        # Un corps illisible compte aussi dans le débit du client.
        if not client_limiter.allow(tenant_id, db, limites.limite(settings, tenant)) and not (
                valide and limites.prioritaire(settings, tenant, alert) and reserve_limiter.allow(tenant_id, db)):
            refus.noter(tenant_id)
            limites.noter_refus(db, tenant_id)
            raise trop()
        if not valide:
            raise HTTPException(400, "Le corps n'est pas un JSON valide.")
        try:
            result = ingest_alert(db, settings, tenant, alert, actor=f"wazuh:{key_name}")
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

    def _ingest_sync(raw: bytes, tenant_id: str, key_name: str) -> JSONResponse:
        alert, valide = _decoder(raw)
        db = portee.session_systeme(SessionLocal, "ingestion")
        try:
            code, contenu, notif_ids = _une(db, tenant_id, key_name, alert, valide)
            return JSONResponse(contenu, status_code=code, background=_envoi(notif_ids))
        finally:
            db.close()

    def _ingest_lot_sync(raw: bytes, tenant_id: str, key_name: str) -> JSONResponse:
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
                    code, contenu, ids = _une(db, tenant_id, key_name, alerte, True)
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

    async def _recevoir(request: Request, authorization: str | None, maximum: int, trop_gros: str) -> tuple[bytes, str, str]:
        """Authentification avant de lire le corps ; accès base hors de la boucle d'événements."""
        _key_id, tenant_id, key_name = await run_in_threadpool(_auth_ingest_key, authorization, client_ip(request))
        declared = request.headers.get("content-length")
        if declared and (not declared.isdigit() or int(declared) > maximum):
            raise HTTPException(413, trop_gros)
        raw = bytearray()
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > maximum:
                raise HTTPException(413, trop_gros)
        return bytes(raw), tenant_id, key_name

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
