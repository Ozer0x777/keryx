"""API REST de Keryx (FastAPI) et service de l'interface web.

Erreurs au format Problem Details [RFC 9457]. Sessions par cookie HttpOnly/Secure/SameSite
+ jeton CSRF en double soumission [RFC 6265, ASVS V3/V7]. En-têtes de sécurité
[RFC 6797 HSTS, RFC 9111 Cache-Control: no-store, CSP]. Limitation de débit [RFC 6585 : 429].
"""
from __future__ import annotations

import dataclasses
import logging
import os
import re
import contextlib
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import attachments as att
from . import audit, routes_admin, routes_astreinte, routes_oidc, routes_ops, routes_isi, routes_parc, pris, routes_pdf, routes_politique, routes_reports, routes_suivi_client, routes_timestamp, routes_virustotal, routes_wazuh, routes_webauthn, routes_work, security
from . import analyse_llm, export_audit, modes, portee, routes_llm, routes_portails, routes_regles, synchro, synchro_portail, taches, timestamping
from . import routes_auth, routes_ingestion
from . import routes_tickets, routes_traitement
from .oidc import load_providers
from .bodylimit import BodyLimitMiddleware
from .config import Settings, mode_taches
from .debit import DbRateLimiter, RateLimiter
from .db import Base, make_engine, make_session_factory, verrouiller_ligne
from . import __version__
from .ids import as_utc, bounded_input_date, rfc3339, utcnow
from .models import (
    LIFECYCLE, TLP, Attachment, AuditEntry, CustodyEvent, Session, Tenant, Ticket, TicketEvent, User, tlp_initial,
    tlp_rang,
)
from .s3store import StorageError
from .models import TERMINAL_STATUSES as TERMINAL

SESSION_COOKIE = "keryx_session"
CSRF_COOKIE = "keryx_csrf"
PROBLEM = "application/problem+json"
IDLE_MINUTES = 30
log = logging.getLogger("keryx")


# ---------------------------------------------------------------- erreurs RFC 9457
def problem(status: int, title: str, detail: str | None = None) -> JSONResponse:
    body: dict[str, Any] = {"type": "about:blank", "title": title, "status": status}
    if detail:
        body["detail"] = detail
    return JSONResponse(body, status_code=status, media_type=PROBLEM, headers={"Cache-Control": "no-store"})


# Actions de l'équipe qui acquittent un ticket (ADR-0032). Une consultation, un commentaire ou une pièce n'en sont pas.
ACQUITTEMENT = frozenset({"prise_en_charge", "affectation", "statut", "qualification"})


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


# ---------------------------------------------------------------- application
def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    modes.valider(settings.mode, settings.portail_client)
    try:
        mode_des_taches = mode_taches(settings)      # api, worker ou aucune (ADR-0043)
    except ValueError as exc:
        raise RuntimeError(str(exc)) from None
    if settings.mode == modes.PORTAIL:
        # Zone d'échange (ADR-0027) : les notifications partent de la console par la zone de notification (PDIS
        # IV.3.12), jamais du portail ; aucune lecture de Wazuh, aucun service externe, aucun SSO (comptes du client
        # dans l'annuaire du portail, IV.3.13.c) ; aucune tâche de fond hors synchronisation.
        settings = dataclasses.replace(settings, smtp_host=None, astreinte_tick_s=0, wazuh_agents_poll_s=0, reglages_seuil_s=0,
                                       audit_controle_s=0, virustotal_enabled=False, oidc_providers=None, oidc_enforce=False)
    # Adresses de sortie réglées par l'exploitant : refus au démarrage plutôt qu'au premier appel.
    try:
        export_audit.verifier_reglage(settings)
    except export_audit.ReglageExportRefuse as exc:
        raise RuntimeError(str(exc)) from None
    if settings.llm_actif:
        try:
            analyse_llm.verifier_reglage(settings)
        except analyse_llm.AdresseModeleRefusee as exc:
            raise RuntimeError(str(exc)) from None
    if settings.tsa_url:
        try:
            timestamping.controler_reglage(settings)
        except timestamping.TimestampError as exc:
            raise RuntimeError(str(exc)) from None
    box = security.SecretBox(settings.secret_key)
    audit.configure(settings.secret_key)
    engine = make_engine(settings.database_url)
    if settings.auto_create_schema:
        Base.metadata.create_all(engine)  # tests uniquement ; sinon `alembic upgrade head`
    SessionLocal = make_session_factory(engine)
    oidc_providers = load_providers(settings.oidc_providers, settings.oidc_allow_http)
    shared = (settings.rate_limit_backend or ("db" if settings.database_url.startswith("postgresql") else "memory")) == "db"

    def limiter(name: str, limit: int, window_s: int):
        return DbRateLimiter(SessionLocal, name, limit, window_s) if shared else RateLimiter(limit, window_s)

    login_ip_limiter = limiter("login_ip", settings.login_ip_limit, 300)
    login_user_limiter = limiter("login_user", settings.login_user_limit, 300)
    # Dépôts de pièces par minute et par utilisateur : chaque dépôt coûte une analyse antivirus et un contrôle d'archive.
    depot_piece_limiter = limiter("depot_piece", settings.depot_piece_user_limit, 60)

    # Pas d'interface Swagger : elle charge ses scripts depuis un CDN (aucun service externe).
    @contextlib.asynccontextmanager
    async def cycle_de_vie(application: FastAPI):
        # Démarrage et arrêt propre des tâches de fond (ADR-0043). Mode « api » : ce processus les exécute. Mode
        # « worker » : aucune ici, `keryx worker` les porte. À l'arrêt (SIGTERM reçu par le serveur) : plus aucun
        # passage ne commence, les passages en cours se terminent dans un délai borné et rendent leur bail.
        executeur = application.state.taches
        if mode_des_taches == "api":
            executeur.demarrer()
        elif mode_des_taches == "worker":
            log.info("KERYX_TACHES=worker : aucune tâche de fond dans l'API, la commande « keryx worker » les exécute.")
        try:
            yield
        finally:
            await run_in_threadpool(executeur.arreter)
            if application.state.export_audit is not None:
                await run_in_threadpool(application.state.export_audit.arreter)

    app = FastAPI(title="Keryx", version=__version__, docs_url=None, redoc_url=None, openapi_url="/api/openapi.json",
                  lifespan=cycle_de_vie)
    app.state.settings = settings
    app.state.engine = engine
    app.state.SessionLocal = SessionLocal
    app.state.box = box

    # -- erreurs
    @app.exception_handler(HTTPException)
    async def _http_exc(_req: Request, exc: HTTPException):
        return problem(exc.status_code, _title(exc.status_code), str(exc.detail) if exc.detail else None)

    @app.exception_handler(RequestValidationError)
    async def _val_exc(_req: Request, exc: RequestValidationError):
        return problem(422, "Requête invalide", "; ".join(str(e.get("msg", "")) for e in exc.errors())[:500])

    @app.exception_handler(Exception)
    async def _any_exc(_req: Request, exc: Exception):
        log.exception("Erreur interne")
        return problem(500, "Erreur interne", "Une erreur inattendue est survenue.")

    # -- portail : seules les routes du rôle Client répondent (avant les en-têtes de sécurité, qui s'appliquent aussi
    # à ses refus)
    if settings.mode == modes.PORTAIL:
        app.add_middleware(modes.FiltrePortail)

    # -- en-têtes de sécurité
    @app.middleware("http")
    async def _headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        # setdefault : une route peut imposer une politique plus stricte (pièces servies en ligne).
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; style-src-attr 'unsafe-inline'; object-src 'none'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # -- taille des corps de requête, bornée avant toute lecture (voir bodylimit.py)
    def _has_full_session(token: str) -> bool:
        db = SessionLocal()
        try:
            s = db.get(Session, security.sha256(token))
            return bool(s and s.stage == "full" and as_utc(s.expires_at) > utcnow())
        finally:
            db.close()

    app.add_middleware(BodyLimitMiddleware, default_limit=settings.max_body_bytes, cookie_name=SESSION_COOKIE,
                       has_session=_has_full_session, large=[
                           (re.compile(r"^/api/v1/tickets/[^/]+/attachments$"), settings.max_attachment_bytes + 1024 * 1024),
                           (re.compile(r"^/api/v1/mitre/import$"), routes_ops.MAX_STIX_BYTES + 1024 * 1024)])

    # -- dépendances
    def get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    # Export syslog du journal d'audit : exportateur à curseur (keryx/export_audit.py). Rien n'est envoyé dans la
    # requête : la tâche « export-audit » du registre (keryx/taches.py) relit la table, donc aussi ce qu'écrivent la
    # ligne de commande, les tâches de fond et la synchronisation. Dans un processus qui n'exécute pas les tâches
    # (commande en ligne, API en mode worker), l'objet ne sert qu'à lire l'état.
    try:
        exportateur = export_audit.Exportateur(settings, SessionLocal) if settings.syslog_host else None
    except export_audit.ReglageExportRefuse as exc:
        raise RuntimeError(str(exc)) from None
    app.state.export_audit = exportateur

    def commit(db: DbSession) -> None:
        ecrit = db.info.pop("audit_ecrit", False)
        db.commit()
        if ecrit and exportateur is not None:
            exportateur.reveiller()

    def _session_from_cookie(request: Request, db: DbSession) -> Session | None:
        token = request.cookies.get(SESSION_COOKIE)
        if not token or len(token) > 100:
            return None
        s = db.get(Session, security.sha256(token))
        now = utcnow()
        if s is None or as_utc(s.expires_at) < now:
            return None
        if s.stage == "full" and as_utc(s.last_seen_at) < now - timedelta(minutes=IDLE_MINUTES):
            return None  # inactivité prolongée [ASVS V7]
        if s.stage == "full" and as_utc(s.last_seen_at) < now - timedelta(seconds=60):
            s.last_seen_at = now
            db.commit()
        return s

    def current_user(request: Request, db: DbSession = Depends(get_db),
                     x_csrf_token: str | None = Header(default=None)) -> User:
        s = _session_from_cookie(request, db)
        if s is None or s.stage != "full":
            raise HTTPException(401, "Authentification requise (mot de passe + code TOTP).")
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            if not x_csrf_token or not security.hmac_equal(x_csrf_token, s.csrf_token):
                raise HTTPException(403, "Jeton CSRF manquant ou invalide.")
        else:
            db.info["lecture_seule"] = True   # une lecture ne verrouille pas le ticket (voir load_ticket)
        user = db.get(User, s.user_id)
        if user is None or not user.active or not modes.role_admis(settings.mode, user.role):
            raise HTTPException(401, "Compte inactif.")
        if user.locked_until and as_utc(user.locked_until) > utcnow():
            raise HTTPException(401, "Compte verrouillé.")
        # Portée de la session : les clients du compte. Toute requête de l'ORM y est bornée, même si une route
        # oublie son filtre (keryx/portee.py, ADR-0044).
        portee.declarer_utilisateur(db, user)
        return user

    def visible_tenant_ids(user: User) -> list[str]:
        """Cloisonnement par client [PDIS IV.3.8.g]. L'admin ne voit aucun ticket [PDIS IV.3.9]."""
        return portee.clients_visibles(user)

    def load_ticket(db: DbSession, user: User, ref: str, verrou: bool = True) -> Ticket:
        """Ticket de cette référence, s'il est dans le périmètre de l'utilisateur. Pour une écriture (toute requête
        autre que GET, HEAD ou OPTIONS, et les saisies du portail rejouées), la ligne est verrouillée jusqu'à la fin de
        la transaction et relue : les contrôles qui suivent (ticket ouvert, transition, verdict) portent sur l'état
        laissé par l'écriture précédente, jamais sur une lecture périmée. Le cloisonnement est vérifié avant le verrou :
        on n'attend jamais sur le ticket d'un autre client. verrou=False : l'appelant verrouille lui-même plus tard
        (verrouiller_ticket)."""
        if user.role == "admin":
            audit.record(db, user.username, "ticket.access_denied", "ticket", ref[:32], None, {"role": "admin"})
            commit(db)
            raise HTTPException(403, "Le rôle Admin n'a pas accès au contenu des tickets.")
        t = db.scalars(select(Ticket).where(Ticket.ref == ref[:32])).first()
        # 404 aussi pour un ticket d'un autre client : on ne révèle pas son existence.
        if t is None or t.tenant_id not in visible_tenant_ids(user):
            audit.record(db, user.username, "ticket.access_denied", "ticket", ref[:32], None, {})
            commit(db)
            raise HTTPException(404, "Ticket introuvable.")
        if verrou and not db.info.get("lecture_seule"):
            verrouiller_ticket(db, t)
        return t

    def verrouiller_ticket(db: DbSession, t: Ticket) -> Ticket:
        """Verrou de ligne du ticket (PostgreSQL), toujours pris avant le verrou du journal d'audit."""
        if verrouiller_ligne(db, Ticket, t.id) is None:   # supprimé entre-temps (destruction des données du client)
            raise HTTPException(404, "Ticket introuvable.")
        return t

    def load_attachment(db: DbSession, user: User, attachment_id: str) -> tuple[Attachment, Ticket]:
        a = db.get(Attachment, attachment_id[:36])
        if a is None or a.tenant_id not in visible_tenant_ids(user):
            raise HTTPException(404, "Pièce introuvable.")
        if user.role == "client" and not a.visible_client:
            raise HTTPException(404, "Pièce introuvable.")
        return a, db.get(Ticket, a.ticket_id)

    def require_role(user: User, *roles: str) -> None:
        if user.role not in roles:
            raise HTTPException(403, "Action non autorisée pour ce rôle.")

    def couvre_tous_les_clients(db: DbSession, user: User) -> bool:
        """Le compte est-il affecté à tous les clients de l'instance ? (ADR-0041, décision 2)"""
        siens = {t.id for t in user.tenants}
        return all(i in siens for i in db.scalars(select(Tenant.id)))

    def require_objets_communs(db: DbSession, user: User, quoi: str) -> None:
        """Un objet commun à tous les clients (modèle de réponse sans client, table et référentiel MITRE) ne s'écrit
        que par un manager affecté à tous les clients : un texte ou une correspondance posés par un manager limité
        atteindraient l'équipe de clients qu'il ne suit pas. L'Admin, qui tient le référentiel MITRE sans donnée de
        client, passe par son contrôle de rôle. [PDIS IV.3.8.g ; PRIS IV.3.d ; ADR-0041, décision 2]"""
        if user.role == "manager" and not couvre_tous_les_clients(db, user):
            raise HTTPException(403, f"{quoi} : réservé à un manager affecté à tous les clients.")

    def admin_guard(user: User = Depends(current_user)) -> None:
        """Contrôle de rôle placé AVANT la validation du corps : un non-admin reçoit 403, jamais le détail du schéma."""
        require_role(user, "admin")

    def input_date(value: datetime | None, what: str, future_days: int = 1) -> datetime | None:
        try:
            return bounded_input_date(value, what, future_days)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    def require_open(t: Ticket) -> None:
        if t.status in TERMINAL:
            raise HTTPException(409, "Ticket clos : modification impossible.")

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "inconnu"

    def sensibilite(db, t: Ticket, valeur: str | None) -> str:
        """Sensibilité d'une pièce : le TLP plancher du client si rien n'est choisi ; jamais en dessous (ADR-0033)."""
        plancher = db.get(Tenant, t.tenant_id).tlp_plancher
        if valeur is None or valeur == "":
            return tlp_initial(plancher)
        if valeur not in TLP:
            raise HTTPException(422, f"Sensibilité attendue parmi : {', '.join(TLP)}.")
        if tlp_rang(valeur) < tlp_rang(plancher):
            raise HTTPException(422, f"La sensibilité d'une pièce de ce client ne descend pas sous {plancher} (politique "
                                     "fixée par le manager).")
        return valeur

    def event(db, t: Ticket, user: User, action: str, details: dict, visible_client: bool = False):
        if action in ACQUITTEMENT and user.role in ("analyst", "manager") and t.acquitted_at is None:
            t.acquitted_at, t.acquitted_by = utcnow(), user.username      # première action humaine (ADR-0032)
        db.add(TicketEvent(ticket_id=t.id, actor=user.username, action=action, details=details,
                           visible_client=visible_client))
        audit.record(db, user.username, f"ticket.{action}", "ticket", t.ref, t.tenant_id, details)

    def sso_only(user: User) -> bool:
        """SSO obligatoire (KERYX_OIDC_ENFORCE) : seul l'Admin garde une authentification locale [ADR-0017]."""
        return bool(settings.oidc_enforce and oidc_providers and user.role != "admin")

    # ---------------------------------------------------------------- tâches de fond
    # Aucun fil n'est démarré ici : les tâches périodiques (relance des notifications, astreinte, seuils des réglages,
    # parc Wazuh, analyse par le modèle, synchronisation des portails, export du journal) sont déclarées dans le
    # registre de keryx/taches.py et démarrées par le cycle de vie de l'application (mode « api ») ou par
    # `keryx worker` (ADR-0043). Voir la construction de l'exécuteur, après les routeurs.

    # Actions qui ouvrent une connexion vers un portail ou un canal de notification à la demande d'un utilisateur
    # (synchronisation immédiate, message d'essai). Chaque routeur y inscrit la sienne. Mode « worker » : l'API ne
    # les exécute pas, elle les confie au worker et attend son résultat (ADR-0041, décision 5 ; PDIS IV.3.8.d).
    sorties: dict = {}

    def sortie(type_: str, params: dict, acteur: str, delai_s: float = 30.0) -> dict:
        if mode_des_taches != "worker":
            return sorties[type_](params)
        r = taches.attendre_resultat(SessionLocal, taches.demander(SessionLocal, type_, params, acteur), delai_s)
        if r is None:
            raise HTTPException(503, "Le worker n'a pas fait cette action à temps : vérifier qu'il tourne "
                                     "(Administration, État du système, tâches de fond).")
        return r

    # ---------------------------------------------------------------- portail séparé : saisies du client (ADR-0037)
    def saisie(db: DbSession, user: User, op: str, t: Ticket, params: dict) -> None:
        """Portail : la saisie du client est inscrite dans la file que la console vient chercher. Sans effet ailleurs.
        À appeler après les contrôles et avant toute écriture de la saisie elle-même."""
        if settings.mode == modes.PORTAIL and user.role == "client":
            synchro_portail.saisir(db, user, op, t, params)

    # ---------------------------------------------------------------- routeurs complémentaires
    ctx = SimpleNamespace(saisie=saisie, admin_guard=admin_guard, sensibilite=sensibilite,
        settings=settings, box=box, SessionLocal=SessionLocal, get_db=get_db, current_user=current_user,
        require_role=require_role, require_open=require_open, commit=commit, load_ticket=load_ticket,
        visible_tenant_ids=visible_tenant_ids, event=event, session_from_cookie=_session_from_cookie,
        client_ip=client_ip,         login_ip_limiter=login_ip_limiter, login_user_limiter=login_user_limiter, sso_only=sso_only,
                set_cookie=_set_cookie, load_attachment=load_attachment, SESSION_COOKIE=SESSION_COOKIE, CSRF_COOKIE=CSRF_COOKIE, oidc_providers=oidc_providers,
        limiter=limiter, input_date=input_date,         require_objets_communs=require_objets_communs, sorties=sorties, sortie=sortie,
        couvre_tous_les_clients=couvre_tous_les_clients, verrouiller_ticket=verrouiller_ticket)

    # ---------------------------------------------------------------- santé
    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    routes_auth.register(app, ctx)
    routes_ingestion.register(app, ctx)

    routes_tickets.register(app, ctx)
    routes_traitement.register(app, ctx)

    # ---------------------------------------------------------------- pièces jointes et preuves
    def attachment_view(a: Attachment) -> dict:
        return {"id": a.id, "kind": a.kind, "filename": a.filename, "content_type": a.content_type, "size": a.size,
                "sha256": a.sha256, "description": a.description, "collected_at": rfc3339(a.collected_at),
                "method": a.method, "sensitivity": a.sensitivity, "location": a.location,
                "scan_status": a.scan_status, "scan_detail": a.scan_detail, "lifecycle": a.lifecycle,
                "visible_client": a.visible_client, "created_at": rfc3339(a.created_at)}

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
                raise HTTPException(403, "Jeton CSRF manquant ou invalide.")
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
            raise HTTPException(422, "Indiquer le motif du téléchargement (chaîne de possession).")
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

    # ---------------------------------------------------------------- administration
    @app.get("/api/v1/audit/verify")
    def audit_verify(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        ok, bad = audit.verify_chain(db)
        count = db.scalar(select(AuditEntry.seq).order_by(AuditEntry.seq.desc()).limit(1)) or 0
        audit.record(db, user.username, "audit.verify", None, None, None, {"ok": ok})
        commit(db)
        return {"chain_ok": ok, "first_broken_seq": bad, "entries": count}

    @app.get("/api/v1/admin/revue-comptes", dependencies=[Depends(admin_guard)])
    def account_review(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Revue des comptes et des droits [PDIS IV.3.4.b, PRIS IV.3.n]."""
        require_role(user, "admin")
        users = db.scalars(select(User).order_by(User.role, User.username)).all()
        audit.record(db, user.username, "admin.account_review", None, None, None, {"count": len(users)})
        commit(db)
        return {"generated_at": rfc3339(utcnow()), "items": [
            {"username": u.username, "display_name": u.display_name, "role": u.role, "active": u.active,
             "clients": [t.key for t in u.tenants], "last_login_at": rfc3339(u.last_login_at),
             "recovery_codes_left": len(u.recovery_codes or []),
             "locked": bool(u.locked_until and as_utc(u.locked_until) > utcnow())} for u in users]}

    ctx.attachment_view, ctx.analyser = attachment_view, analyser
    routes_admin.register(app, ctx)
    routes_work.register(app, ctx)
    routes_reports.register(app, ctx)
    routes_ops.register(app, ctx)
    routes_webauthn.register(app, ctx)
    routes_oidc.register(app, ctx)
    routes_timestamp.register(app, ctx)
    routes_isi.register(app, ctx)
    routes_wazuh.register(app, ctx)
    routes_parc.register(app, ctx)
    routes_virustotal.register(app, ctx)
    routes_llm.register(app, ctx)
    routes_politique.register(app, ctx)
    routes_regles.register(app, ctx)
    routes_astreinte.register(app, ctx)
    routes_suivi_client.register(app, ctx)
    pris.register(app, ctx)
    routes_pdf.register(app, ctx)   # après les routes JSON dont il reprend les réponses
    routes_portails.register(app, ctx)
    if settings.mode == modes.CONSOLE:
        # Synchronisation vers les portails déclarés (ADR-0037) : file d'envoi tenue dans chaque transaction.
        app.state.reveil_synchro = synchro.demarrer(app, SessionLocal, settings, box)
    elif settings.mode == modes.PORTAIL:
        synchro_portail.suivre_saisies(SessionLocal)
    # Exécuteur des tâches de fond : construit toujours (l'état se lit dans tout processus), démarré seulement par le
    # cycle de vie de l'API en mode « api » ou par `keryx worker`.
    app.state.taches = taches.Executeur(SessionLocal, settings, taches.registre(
        settings, app=app, SessionLocal=SessionLocal, box=box, exportateur=exportateur, sorties=sorties))

    # ---------------------------------------------------------------- interface web
    dist = settings.web_dist
    if os.path.isdir(os.path.join(dist, "assets")):
        app.mount("/assets", StaticFiles(directory=os.path.join(dist, "assets")), name="assets")

    @app.get("/favicon.svg", include_in_schema=False)
    def favicon():
        # Seul fichier statique servi à la racine : le reste des chemins à extension reçoit un 404 (voir ci-dessous).
        path = os.path.join(dist, "favicon.svg")
        if not os.path.isfile(path):
            raise HTTPException(404, "Ressource introuvable.")
        return FileResponse(path, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(404, "Ressource introuvable.")
        # Aucune route de l'interface ne commence par un point ni ne se termine par une extension de fichier : ces
        # chemins (/.git, /.env, /x.php, /backup.zip…) reçoivent un vrai 404, pas la page d'accueil avec un statut 200.
        last = full_path.rsplit("/", 1)[-1]
        if any(seg.startswith(".") for seg in full_path.split("/")) or re.search(r"\.[A-Za-z0-9]{1,8}$", last):
            raise HTTPException(404, "Ressource introuvable.")
        index = os.path.join(dist, "index.html")
        if not os.path.isfile(index):
            raise HTTPException(404, "Interface web non construite (voir web/README).")
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    return app


def _set_cookie(response: Response, name: str, value: str, settings: Settings, http_only: bool, max_age: int) -> None:
    response.set_cookie(name, value, max_age=max_age, httponly=http_only, secure=settings.cookie_secure,
                        samesite="strict", path="/")


def _title(status: int) -> str:
    return {
        400: "Requête incorrecte", 401: "Non authentifié", 403: "Accès refusé", 404: "Introuvable",
        405: "Méthode non autorisée", 409: "Conflit", 410: "Plus disponible", 413: "Contenu trop volumineux",
        422: "Requête invalide", 429: "Trop de requêtes",
    }.get(status, "Erreur")
