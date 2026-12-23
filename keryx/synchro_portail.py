"""Portail d'un client (zone d'échange) : interface de synchronisation et file des saisies (ADR-0027 ; ADR-0037).

L'interface de synchronisation est une application distincte, servie sur son propre port en TLS mutuel (keryx/pki.py,
`keryx portail-sync`) : seule la console, qui présente son certificat client, s'y connecte (PDIS IV.3.8.c, IV.3.13.c).
Elle ne fait que répondre : le portail n'ouvre jamais de connexion vers la zone d'analyse (décision 3).

Ce que le client saisit sur son portail est appliqué tout de suite dans la base du portail (il voit son commentaire),
et inscrit dans la file des saisies. La console vient la chercher, rejoue chaque saisie chez elle, puis renvoie sa
propre version des objets avec l'accusé de traitement : le portail retire alors ses objets provisoires. Tant qu'une
saisie attend, les objets du ticket qu'elle touche ne sont pas remplacés (la console les renverra).

Un dépôt du client est supprimé du portail dès que la console l'a rapatrié et inscrit au registre : le système
d'échange ne stocke pas durablement ce qui transite (guide ANSSI-PA-022 v3.0, R57). Le contexte que l'équipe met à
disposition du client (pièces visibles) n'est pas un transit : il reste.
"""
from __future__ import annotations

import base64
import binascii

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session as DbSession

from . import __version__, audit, portee, projection
from . import attachments as att
from .db import make_engine, make_session_factory
from .ids import rfc3339, utcnow, uuid7
from .models import (
    Attachment,
    AuditEntry,
    Comment,
    InboxItem,
    Saisie,
    Session,
    SyncRecu,
    Tenant,
    Ticket,
    TicketEvent,
    User,
    WebAuthnCredential,
)

MAX_CORPS = 64 * 1024 * 1024
PROVISOIRES = {"commentaire": Comment, "evenement": TicketEvent, "piece": Attachment, "cloche": InboxItem}
_PAR_CLASSE = {v: k for k, v in PROVISOIRES.items()}


# ---------------------------------------------------------------------------------------------- saisies
def suivre_saisies(SessionLocal) -> None:
    """Portail : les objets créés pendant une saisie du client sont notés comme provisoires (retirés à l'accusé de la
    console, qui renvoie les siens)."""
    from sqlalchemy import event

    @event.listens_for(SessionLocal, "before_flush")
    def _avant(session, _ctx, _instances):
        s = session.info.get("saisie")
        if s is None:
            return
        notes = list(s.objets or [])
        for obj in session.new:
            kind = _PAR_CLASSE.get(type(obj))
            if kind is None:
                continue
            if obj.id is None:
                obj.id = uuid7()
            if [kind, obj.id] not in notes:
                notes.append([kind, obj.id])
            if kind == "piece":
                s.piece_id = obj.id
        s.objets = notes

    @event.listens_for(SessionLocal, "after_commit")
    def _fin(session):
        session.info.pop("saisie", None)

    @event.listens_for(SessionLocal, "after_rollback")
    def _annule(session):
        session.info.pop("saisie", None)


def saisir(db: DbSession, user: User, op: str, t: Ticket, params: dict) -> None:
    """Inscrit une saisie du client dans la file du portail (même transaction que son effet local)."""
    s = Saisie(id=uuid7(), op=op, user_id=user.id, username=user.username, ticket_id=t.id, params=params, objets=[],
               etat="en_attente")
    db.add(s)
    db.info["saisie"] = s


def _retirer(db: DbSession, settings, kind: str, oid: str) -> None:
    obj = db.get(PROVISOIRES[kind], oid)
    if obj is None:
        return
    if kind == "piece" and obj.storage_name:
        try:
            att.destroy(settings, obj.storage_name, att.isole(obj.scan_status))
        except FileNotFoundError:
            pass
    db.delete(obj)
    db.flush()


def accuser(db: DbSession, settings, accuses: list[dict]) -> int:
    n = 0
    for a in accuses:
        s = db.scalars(select(Saisie).where(Saisie.id == str(a.get("id", ""))[:36])).first()
        if s is None or s.etat != "en_attente":
            continue
        for kind, oid in s.objets or []:
            if kind in PROVISOIRES:
                _retirer(db, settings, kind, oid)
        s.etat = "appliquee" if a.get("etat") == "appliquee" else "refusee"
        s.motif = (a.get("motif") or "")[:300] or None
        s.traitee_at = utcnow()
        s.params = {}            # rien ne reste de la saisie sur le portail une fois traitée (R57)
        n += 1
    return n


# ---------------------------------------------------------------------------------------------- application
def _cloison(db: DbSession, settings, tenant: Tenant | None, kind: str, data: dict) -> None:
    """Le portail n'accepte que les objets de son client (même si la console se trompait d'adresse)."""
    if kind == "client":
        if data.get("key") != settings.portail_client:
            raise HTTPException(409, "Objet d'un autre client.")
        if tenant is not None and data["id"] != tenant.id:
            raise HTTPException(409, "Identifiant du client différent de celui du portail.")
        return
    if tenant is None:
        raise HTTPException(409, "Le client du portail doit être reçu en premier.")
    if "tenant_id" in data and data["tenant_id"] != tenant.id:
        raise HTTPException(409, "Objet d'un autre client.")
    if kind in ("commentaire", "evenement"):
        t = db.get(Ticket, data.get("ticket_id"))
        if t is None or t.tenant_id != tenant.id:
            raise HTTPException(409, "Objet d'un ticket inconnu du portail.")
    if kind == "cloche":
        u = db.get(User, data.get("user_id"))
        if u is None or u.role != "client":
            raise HTTPException(409, "Notification d'un compte inconnu du portail.")


def _compte(db: DbSession, tenant: Tenant, oid: str, data: dict) -> None:
    """Compte du client (décision 2) : son cycle de vie vient de la console ; ses secrets (mot de passe, second
    facteur) ne vivent que sur le portail. Une nouvelle activation (création, réinitialisation demandée à l'Admin)
    efface les secrets locaux ; le code d'activation, remis hors bande, sert alors de mot de passe temporaire."""
    if data.get("role") != "client":
        raise HTTPException(409, "Seuls les comptes du rôle Client vivent sur un portail.")
    u = db.get(User, oid)
    reinit = u is None or (data.get("activation_gen") or 0) > (u.activation_gen or 0)
    garde = None if reinit else (u.enroll_code_hash, u.enroll_code_expires)
    projection.appliquer(db, "compte", oid, data)
    u = db.get(User, oid)
    if reinit:
        u.password_hash, u.totp_secret, u.recovery_codes = projection.INUTILISABLE, "", []
        u.enrolled, u.last_totp_step, u.failed_attempts, u.locked_until = False, None, 0, None
        db.execute(delete(WebAuthnCredential).where(WebAuthnCredential.user_id == u.id))
        db.execute(delete(Session).where(Session.user_id == u.id))
    else:
        u.enroll_code_hash, u.enroll_code_expires = garde
    if not u.active:
        db.execute(delete(Session).where(Session.user_id == u.id))
    u.tenants = [tenant]
    db.flush()


def appliquer_lot(db: DbSession, settings, corps: dict) -> dict:
    tenant = db.scalars(select(Tenant).where(Tenant.key == settings.portail_client)).first()
    accuses = accuser(db, settings, corps.get("saisies_traitees") or [])
    db.flush()
    attente = set(db.scalars(select(Saisie.ticket_id).where(Saisie.etat == "en_attente")))
    appliques, ignores, differes = [], [], []
    versions: dict[str, int] = {}
    for o in corps.get("objets") or []:
        kind, oid, version, data = o.get("type"), str(o.get("id", ""))[:36], int(o.get("version", 0)), o.get("data")
        if kind not in projection.TYPES or not oid or version < 1:
            raise HTTPException(422, "Objet de synchronisation invalide.")
        cle = f"{kind}:{oid}"
        recu = db.get(SyncRecu, (kind, oid))
        if recu is not None and version <= recu.version:
            ignores.append(cle)                    # rejeu ou message en retard : jamais de retour en arrière
            versions[cle] = recu.version           # la console repart d'un numéro supérieur (réponse perdue)
            continue
        ticket_id = oid if kind == "ticket" else ((data or {}).get("ticket_id") or (recu.ticket_id if recu else None))
        if ticket_id and ticket_id in attente:
            differes.append(cle)
            continue
        if data is None:
            if kind == "piece":
                a = db.get(Attachment, oid)
                if a is not None and a.storage_name:
                    att.destroy(settings, a.storage_name, False)
            if kind == "compte":
                db.execute(delete(Session).where(Session.user_id == oid))
            projection.supprimer(db, kind, oid)
        else:
            _cloison(db, settings, tenant, kind, data)
            if kind == "compte":
                _compte(db, tenant, oid, data)
            elif kind == "cloche":
                u = db.get(User, data["user_id"])
                if (u.notif_prefs or {}).get(data.get("kind")) is not False or db.get(InboxItem, oid):
                    projection.appliquer(db, kind, oid, data)
            else:
                projection.appliquer(db, kind, oid, data)
            if kind == "client":
                tenant = db.get(Tenant, oid)
            if kind == "piece":
                if o.get("contenu"):
                    try:
                        contenu = base64.b64decode(o["contenu"], validate=True)
                    except (binascii.Error, ValueError):
                        raise HTTPException(422, "Contenu de pièce invalide.") from None
                    try:
                        projection.poser_contenu(db, settings, oid, contenu)
                    except ValueError as exc:
                        raise HTTPException(422, str(exc)) from None
                elif o.get("sans_contenu"):
                    a = db.get(Attachment, oid)
                    if a.storage_name:
                        att.destroy(settings, a.storage_name, False)
                        a.storage_name = None
        if recu is None:
            recu = SyncRecu(type=kind, objet_id=oid)
            db.add(recu)
        recu.version, recu.ticket_id = version, ticket_id
        db.flush()
        appliques.append(cle)
    if appliques or accuses:
        audit.record(db, "console", "sync.reception", "tenant", settings.portail_client, tenant.id if tenant else None,
                     {"appliques": len(appliques), "ignores": len(ignores), "differes": len(differes), "saisies": accuses})
    return {"appliques": appliques, "ignores": ignores, "differes": differes, "saisies_traitees": accuses,
            "versions": versions}


# ---------------------------------------------------------------------------------------------- application ASGI
def create_sync_app(settings, SessionLocal=None) -> FastAPI:
    """Interface de synchronisation d'un portail. À servir seulement en TLS mutuel (`keryx portail-sync`)."""
    if settings.mode != "portail":
        raise RuntimeError("L'interface de synchronisation ne sert qu'en mode portail.")
    audit.configure(settings.secret_key)
    if SessionLocal is None:
        SessionLocal = make_session_factory(make_engine(settings.database_url))
    app = FastAPI(title="Keryx synchronisation", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)

    def db_() -> DbSession:
        return portee.session_systeme(SessionLocal, "interface de synchronisation du portail")

    @app.middleware("http")
    async def _borne(request: Request, call_next):
        n = request.headers.get("content-length")
        if request.method == "POST" and (not n or not n.isdigit() or int(n) > MAX_CORPS):
            return JSONResponse({"title": "Corps absent ou trop volumineux", "status": 413}, status_code=413)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/sync/v1/etat")
    def etat():
        db = db_()
        try:
            return {"client": settings.portail_client, "version": __version__,
                    "saisies": db.scalar(select(func.count()).select_from(Saisie).where(Saisie.etat == "en_attente")),
                    "audit": audit.head(db)[0]}
        finally:
            db.close()

    @app.get("/sync/v1/saisies")
    def saisies(limite: int = Query(default=50, ge=1, le=200)):
        db = db_()
        try:
            rows = db.scalars(select(Saisie).where(Saisie.etat == "en_attente").order_by(Saisie.seq).limit(limite)).all()
            out = []
            for s in rows:
                p = dict(s.params or {})
                if s.op == "piece" and s.piece_id:
                    a = db.get(Attachment, s.piece_id)
                    if a is not None:
                        p.update({"filename": a.filename, "content_type": a.content_type, "sha256": a.sha256,
                                  "scan_status": a.scan_status})
                out.append({"id": s.id, "seq": s.seq, "op": s.op, "user_id": s.user_id, "username": s.username,
                            "piece_id": s.piece_id,
                            "ticket_id": s.ticket_id, "params": p, "created_at": rfc3339(s.created_at)})
            return {"items": out}
        finally:
            db.close()

    @app.get("/sync/v1/saisies/{sid}/fichier")
    def fichier(sid: str):
        db = db_()
        try:
            s = db.scalars(select(Saisie).where(Saisie.id == sid[:36], Saisie.etat == "en_attente")).first()
            a = db.get(Attachment, s.piece_id) if s and s.piece_id else None
            if a is None or not a.storage_name:
                raise HTTPException(404, "Fichier introuvable.")
            isole = att.isole(a.scan_status)
            # Un fichier isolé voyage dans son archive chiffrée (jamais en clair, IV.3.13.a).
            data = att.read(settings, a.storage_name, isole)
            audit.record(db, "console", "sync.fichier", "attachment", a.id, a.tenant_id,
                         {"sha256": a.sha256, "isole": isole})
            db.commit()
            return Response(data, media_type="application/octet-stream", headers={"X-Keryx-Isole": "1" if isole else "0"})
        finally:
            db.close()

    @app.post("/sync/v1/objets")
    def objets(corps: dict):
        db = db_()
        try:
            out = appliquer_lot(db, settings, corps)
            db.commit()
            return out
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @app.get("/sync/v1/audit")
    def journal(apres: int = Query(default=0, ge=0), limite: int = Query(default=500, ge=1, le=2000)):
        db = db_()
        try:
            rows = db.scalars(select(AuditEntry).where(AuditEntry.seq > apres).order_by(AuditEntry.seq).limit(limite)).all()
            return {"items": [{"seq": e.seq, "ts": e.ts, "actor": e.actor, "action": e.action,
                               "object_type": e.object_type, "object_id": e.object_id, "tenant_id": e.tenant_id,
                               "details": e.details, "prev_hash": e.prev_hash, "hash": e.hash} for e in rows]}
        finally:
            db.close()

    return app
