"""Pièces jointes et preuves d'un ticket : dépôt, preuve externe, téléchargement, chaîne de possession, cycle de vie.

Chaque pièce porte son empreinte SHA-256, passe par l'antivirus avant d'être enregistrée et garde la trace de qui l'a
déposée, consultée, restituée ou détruite [ISO/IEC 27037 ; PRIS VI.2.4 ; PDIS IV.3.13.a]. Le stockage et l'analyse
sont dans keryx/attachments.py.
"""
from __future__ import annotations

import logging
from datetime import datetime
from urllib.parse import quote

from fastapi import Depends, File, Form, Header, HTTPException, Request, Response, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import attachments as att
from . import audit, security
from .ids import rfc3339
from .models import LIFECYCLE, Attachment, CustodyEvent, Tenant, User
from .s3store import StorageError

log = logging.getLogger("keryx")


class ExternalEvidenceIn(BaseModel):
    description: str = Field(min_length=3, max_length=5000)
    collected_at: datetime
    method: str = Field(min_length=3, max_length=500)
    sensitivity: str | None = None      # vide : TLP plancher du client (ADR-0033)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    location: str = Field(min_length=3, max_length=500)
    size: int = Field(default=0, ge=0, le=2**50)
    filename: str = Field(default="preuve externe", max_length=200)


class LifecycleIn(BaseModel):
    lifecycle: str
    reason: str = Field(min_length=3, max_length=500)


# Cycle de vie d'une pièce : états atteignables depuis chaque état [PRIS VI.2.4].
LIFECYCLE_NEXT = {"conserve": ("restitue", "detruit"), "restitue": ("detruit",)}


def register(app, ctx) -> None:
    settings, get_db, current_user, commit = ctx.settings, ctx.get_db, ctx.current_user, ctx.commit
    require_role, require_open, event, saisie = ctx.require_role, ctx.require_open, ctx.event, ctx.saisie
    load_ticket, load_attachment, verrouiller_ticket = ctx.load_ticket, ctx.load_attachment, ctx.verrouiller_ticket
    input_date, sensibilite, _session_from_cookie = ctx.input_date, ctx.sensibilite, ctx.session_from_cookie
    # Dépôts de pièces par minute et par utilisateur : chaque dépôt coûte une analyse antivirus et un contrôle d'archive.
    depot_piece_limiter = ctx.limiter("depot_piece", settings.depot_piece_user_limit, 60)

    def attachment_view(a: Attachment) -> dict:
        return {"id": a.id, "kind": a.kind, "filename": a.filename, "content_type": a.content_type, "size": a.size,
                "sha256": a.sha256, "description": a.description, "collected_at": rfc3339(a.collected_at),
                "method": a.method, "sensitivity": a.sensitivity, "location": a.location,
                "scan_status": a.scan_status, "scan_detail": a.scan_detail, "lifecycle": a.lifecycle,
                "visible_client": a.visible_client, "created_at": rfc3339(a.created_at)}

    def quota(db: DbSession, tenant: Tenant, ajout: int) -> None:
        try:
            att.controler_quota(db, settings, tenant, ajout)
        except att.AttachmentRejected as exc:
            raise HTTPException(413, str(exc)) from None

    ctx.quota_pieces = quota

    @app.post("/api/v1/tickets/{ref}/attachments", status_code=201)
    def upload_attachment(ref: str, request: Request, file: UploadFile = File(...),
                          description: str = Form(min_length=3, max_length=5000),
                          collected_at: datetime = Form(...), method: str = Form(min_length=3, max_length=500),
                          sensitivity: str | None = Form(None), visible_client: bool = Form(False),
                          embedded: bool = Form(False),
                          user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        # Limite de débit par utilisateur, avant tout travail. Le rejeu d'une saisie du portail (synchro.rejouer) en est
        # dispensé : le dépôt a déjà été compté sur le portail, et un rattrapage après une coupure ne doit pas échouer.
        if not getattr(request.state, "rejeu_portail", False) and not depot_piece_limiter.allow(user.id, db):
            raise HTTPException(429, "Trop de dépôts de pièces en peu de temps : réessayer dans une minute.")
        # Pas de verrou ici : il est pris après l'analyse antivirus, pour ne pas faire attendre les autres écritures
        # du ticket (ni l'ingestion du client) pendant l'analyse du fichier.
        t = load_ticket(db, user, ref, verrou=False)
        require_open(t)  # chaîne de possession figée sur un ticket clos [ISO/IEC 27037]
        collected_at = input_date(collected_at, "Date de collecte")
        if embedded:
            # Image insérée depuis l'éditeur : jamais visible au dépôt ; elle le devient à l'enregistrement d'un contenu
            # visible qui la référence (voir reveal_embedded_images). Le dépôt d'un client reste visible par le client.
            visible_client = False
        sensitivity = sensibilite(db, t, sensitivity)
        declared = request.headers.get("content-length")
        if not (declared and declared.isdigit()):
            # Sans Content-Length (envoi chunked), le corps serait entièrement écrit sur disque avant tout contrôle.
            raise HTTPException(411, "En-tête Content-Length obligatoire pour déposer une pièce.")
        tenant = db.get(Tenant, t.tenant_id)
        limit = min(settings.max_attachment_bytes, (tenant.max_attachment_mb or 20) * 1024 * 1024)
        if int(declared) > limit + 64 * 1024:
            raise HTTPException(413, f"Fichier trop volumineux ({limit // (1024 * 1024)} Mo maximum) : déclarer une preuve externe.")
        saisie(db, user, "piece", t, {"description": description, "collected_at": rfc3339(collected_at), "method": method,
                                      "sensitivity": sensitivity, "embedded": embedded})
        data = file.file.read(limit + 1)
        try:
            prepared = att.prepare(data, settings, limit)
        except att.AttachmentRejected as exc:
            raise HTTPException(413 if "volumineux" in str(exc) else 422, str(exc))
        if not getattr(request.state, "rejeu_portail", False):      # une pièce déjà acceptée par le portail n'est pas perdue
            quota(db, tenant, len(prepared.content))
        status, detail = analyser(db, t, user, att.safe_filename(file.filename or "fichier"), prepared.content, prepared.kind,
                                  prepared.sha256, verrou=True)
        quarantined = att.isole(status)
        try:
            storage = att.store(settings, prepared.content, quarantined)
        except StorageError as exc:
            log.error("Stockage des pièces : %s", exc)
            raise HTTPException(502, "Le stockage des pièces est indisponible : la pièce n'a pas été enregistrée.")
        try:
            return _record_attachment(db, t, user, file, prepared, storage, status, detail, quarantined,
                                      description, collected_at, method, sensitivity, visible_client)
        except BaseException:
            att.destroy(settings, storage, quarantined)  # pas de fichier orphelin si la base échoue
            raise

    def analyser(db, t, user, nom: str, content: bytes, kind: str, sha256: str, verrou: bool = False) -> tuple[str, str | None]:
        """Antivirus, puis détection des fichiers qu'il ne peut pas analyser ; chaque passage est journalisé avec
        l'horodate, le nom et l'empreinte du fichier (PDIS IV.3.13.a). verrou : le ticket, chargé sans verrou, est
        verrouillé après l'analyse et avant le journal ; une clôture survenue pendant l'analyse refuse le dépôt."""
        status, detail = att.scan(content, settings)
        if status != "quarantaine":
            motif = att.non_analysable(content, kind)
            if motif:
                status, detail = "non_analysable", motif
        if verrou and not db.info.get("lecture_seule"):
            verrouiller_ticket(db, t)
            require_open(t)
        audit.record(db, user.username, "antivirus.analyse", "ticket", t.ref, t.tenant_id,
                     {"fichier": nom[:200], "sha256": sha256, "resultat": status, **({"detail": detail} if detail else {})})
        return status, detail

    def _record_attachment(db, t, user, file, prepared, storage, status, detail, quarantined,
                           description, collected_at, method, sensitivity, visible_client):
        a = Attachment(
            ticket_id=t.id, tenant_id=t.tenant_id, kind=prepared.kind,
            filename=att.safe_filename(file.filename or "fichier"), storage_name=storage,
            content_type=prepared.content_type, size=len(prepared.content), sha256=prepared.sha256,
            description=description, collected_at=collected_at, method=method, sensitivity=sensitivity,
            scan_status=status, scan_detail=detail,
            visible_client=True if user.role == "client" else visible_client, uploaded_by=user.id,
        )
        db.add(a)
        db.flush()
        reason = f"empreinte reçue {prepared.original_sha256}" if prepared.original_sha256 != prepared.sha256 else ""
        db.add(CustodyEvent(attachment_id=a.id, actor=user.username, action="depot", reason=reason))
        event(db, t, user, "piece_jointe", {"id": a.id, "fichier": a.filename, "sha256": a.sha256,
                                            "antivirus": status}, visible_client=a.visible_client)
        commit(db)
        return attachment_view(a)

    @app.post("/api/v1/tickets/{ref}/preuves-externes", status_code=201)
    def external_evidence(ref: str, body: ExternalEvidenceIn, user: User = Depends(current_user),
                          db: DbSession = Depends(get_db)):
        """Preuve de plus de 20 Mo conservée hors de Keryx (support hors ligne) [PRIS VI.2.4]."""
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        require_open(t)
        body.sensitivity = sensibilite(db, t, body.sensitivity)
        body.collected_at = input_date(body.collected_at, "Date de collecte")
        a = Attachment(ticket_id=t.id, tenant_id=t.tenant_id, kind="preuve_externe",
                       filename=att.safe_filename(body.filename), storage_name=None, size=body.size,
                       sha256=body.sha256, description=body.description, collected_at=body.collected_at,
                       method=body.method, sensitivity=body.sensitivity, location=body.location,
                       scan_status="non_analyse", uploaded_by=user.id)
        db.add(a)
        db.flush()
        db.add(CustodyEvent(attachment_id=a.id, actor=user.username, action="declaration", reason=body.location))
        event(db, t, user, "preuve_externe", {"id": a.id, "sha256": a.sha256, "lieu": a.location})
        commit(db)
        return attachment_view(a)

    @app.get("/api/v1/attachments/{attachment_id}/content")
    def download_attachment(attachment_id: str, request: Request, motif: str | None = None,
                            confirmer_malveillant: bool = False, x_csrf_token: str | None = Header(default=None),
                            user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        a, t = load_attachment(db, user, attachment_id)
        if a.kind != "image" or att.isole(a.scan_status):
            # Un fichier se télécharge par un appel explicite de l'interface (jeton CSRF), jamais par une balise <img> ou
            # un lien glissé dans un contenu : sinon un tiers ferait inscrire un téléchargement, avec le motif de son
            # choix, au nom de qui ouvre le ticket (chaîne de possession, ISO/IEC 27037).
            s = _session_from_cookie(request, db)
            if not s or not x_csrf_token or not security.hmac_equal(x_csrf_token, s.csrf_token):
                raise HTTPException(403, "Token CSRF manquant ou invalide.")
        if a.kind == "preuve_externe" or not a.storage_name or a.lifecycle != "conserve":
            raise HTTPException(410, "Contenu non disponible dans Keryx (preuve externe, restituée ou détruite).")
        quarantined = att.isole(a.scan_status)
        if quarantined:
            if user.role == "client":
                raise HTTPException(404, "Pièce introuvable.")
            if not confirmer_malveillant or not motif or len(motif) < 3:
                raise HTTPException(409, "Fichier isolé (quarantaine, ou impossible à analyser par l'antivirus) : confirmer le "
                                         "téléchargement et indiquer un motif.")
        if a.kind == "fichier" and (not motif or len(motif) < 3):
            raise HTTPException(422, "Indiquer le motif du téléchargement (chain of custody).")
        try:
            data = att.read(settings, a.storage_name, quarantined)
        except FileNotFoundError:
            raise HTTPException(410, "Fichier introuvable sur le stockage : signaler à l'administrateur.")
        except StorageError as exc:
            log.error("Lecture d'une pièce : %s", exc)
            raise HTTPException(502, "Le stockage des pièces est indisponible ou la pièce est altérée : signaler à l'administrateur.")
        db.add(CustodyEvent(attachment_id=a.id, actor=user.username,
                            action="telechargement" if a.kind == "fichier" else "consultation",
                            reason=(motif or "")[:500]))
        audit.record(db, user.username, "attachment.download", "attachment", a.id, a.tenant_id,
                     {"ticket": t.ref, "motif": (motif or "")[:200], "quarantaine": quarantined})
        commit(db)
        inline = a.kind == "image" and not quarantined
        name = a.filename + (".quarantaine.zip" if quarantined else "")
        disposition = ("inline" if inline else "attachment") + f"; filename*=UTF-8''{quote(name)}"
        return Response(content=data, media_type=a.content_type if inline else "application/octet-stream",
                        headers={"Content-Disposition": disposition, "Cache-Control": "no-store",
                                 "Content-Security-Policy": "default-src 'none'; sandbox"})

    @app.get("/api/v1/attachments/{attachment_id}/custody")
    def custody(attachment_id: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        a, t = load_attachment(db, user, attachment_id)
        rows = db.scalars(select(CustodyEvent).where(CustodyEvent.attachment_id == a.id).order_by(CustodyEvent.ts)).all()
        out = {"items": [{"ts": rfc3339(c.ts), "actor": c.actor, "action": c.action, "reason": c.reason}
                         for c in rows]}
        # La consultation de la chaîne de possession (qui a touché la pièce, quand, pourquoi) est elle-même tracée.
        audit.record(db, user.username, "attachment.custody_read", "attachment", a.id, a.tenant_id,
                     {"ticket": t.ref, "count": len(rows)})
        commit(db)
        return out

    @app.post("/api/v1/attachments/{attachment_id}/lifecycle")
    def lifecycle(attachment_id: str, body: LifecycleIn, user: User = Depends(current_user),
                  db: DbSession = Depends(get_db)):
        """Restitution (analyste, manager) ou destruction (manager seulement) [PRIS VI.2.4]."""
        require_role(user, "analyst", "manager")
        a, t = load_attachment(db, user, attachment_id)
        if body.lifecycle not in LIFECYCLE or body.lifecycle == "conserve":
            raise HTTPException(422, "Cycle de vie attendu : restitue ou detruit.")
        # conservée → restituée ou détruite ; restituée → détruite (son contenu, resté sur le stockage, doit pouvoir être
        # supprimé) ; une pièce détruite ne change plus d'état.
        if body.lifecycle not in LIFECYCLE_NEXT.get(a.lifecycle, ()):
            raise HTTPException(409, "Cette pièce est déjà détruite." if a.lifecycle == "detruit"
                                else "Cette pièce est déjà restituée : seule sa destruction reste possible.")
        if body.lifecycle == "detruit":
            require_role(user, "manager")
        a.lifecycle = body.lifecycle
        db.add(CustodyEvent(attachment_id=a.id, actor=user.username, action=body.lifecycle, reason=body.reason))
        event(db, t, user, "piece_jointe_" + body.lifecycle, {"id": a.id, "sha256": a.sha256, "motif": body.reason})
        commit(db)
        # Suppression du fichier seulement une fois la destruction enregistrée en base.
        if body.lifecycle == "detruit" and a.storage_name:
            try:
                att.destroy(settings, a.storage_name, att.isole(a.scan_status))
            except StorageError as exc:  # la destruction est déjà tracée : l'objet restant est à purger à la main
                log.error("Destruction d'un objet à vérifier (pièce %s) : %s", a.id, exc)
        return attachment_view(a)

    # Vue d'une pièce et analyse antivirus : reprises par la fiche du ticket et la capture du contexte Wazuh.
    ctx.attachment_view, ctx.analyser = attachment_view, analyser
