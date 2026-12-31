"""Ingestion des alertes Wazuh : POST /api/v1/ingest/wazuh, authentifiée par la clé d'API du client.

La clé est vérifiée avant de lire le corps ; l'alerte devient un ticket pré-rempli ou se rattache à un ticket ouvert
(keryx/ingest.py). Les notifications sont inscrites par la transaction et envoyées après elle (ADR-0041, ADR-0043).
"""
from __future__ import annotations

import json

from fastapi import Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy import select
from starlette.background import BackgroundTask

from . import audit, limites, portee, security
from .debit import RateLimiter
from .ids import utcnow
from .ingest import AlertRejected, ingest_alert
from .models import ApiKey, Tenant
from .notify import immediat as notify_immediat
from .notify import send_pending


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

    def _ingest_sync(raw: bytes, tenant_id: str, key_name: str) -> JSONResponse:
        try:
            alert, valide = json.loads(raw, parse_constant=_reject_constant), True
        except (ValueError, UnicodeDecodeError, RecursionError):
            alert, valide = None, False
        db = portee.session_systeme(SessionLocal, "ingestion")
        try:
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
                return JSONResponse({"status": "ignored", "reason": result.reason}, status_code=202)
            if result.status == "ecartee":
                # Exception appliquée par Keryx (ADR-0040, lot 6) : alerte gardée, rattachée au réglage, sans ticket.
                return JSONResponse({"status": "ecartee", "reglage": result.reason}, status_code=202)
            if result.status == "battement":
                return JSONResponse({"status": "battement"}, status_code=202,
                                    background=BackgroundTask(send_pending, SessionLocal, settings, notif_ids) if notif_ids else None)
            return JSONResponse(
                {"status": result.status, "ticket": result.ticket.ref, "occurrences": result.ticket.occurrences},
                status_code=201 if result.status == "created" else 200,
                background=BackgroundTask(send_pending, SessionLocal, settings, notif_ids) if notif_ids else None,
            )
        finally:
            db.close()

    @app.post("/api/v1/ingest/wazuh")
    async def ingest(request: Request, authorization: str | None = Header(default=None)):
        ip = client_ip(request)
        # Authentification avant de lire le corps ; accès base hors de la boucle d'événements.
        _key_id, tenant_id, key_name = await run_in_threadpool(_auth_ingest_key, authorization, ip)
        declared = request.headers.get("content-length")
        if declared and (not declared.isdigit() or int(declared) > settings.max_alert_bytes):
            raise HTTPException(413, "Alerte trop volumineuse.")
        raw = bytearray()
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > settings.max_alert_bytes:
                raise HTTPException(413, "Alerte trop volumineuse.")
        return await run_in_threadpool(_ingest_sync, bytes(raw), tenant_id, key_name)
