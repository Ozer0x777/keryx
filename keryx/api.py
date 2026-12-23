"""API REST de Keryx (FastAPI) et service de l'interface web.

Erreurs au format Problem Details [RFC 9457]. Sessions par cookie HttpOnly/Secure/SameSite
+ jeton CSRF en double soumission [RFC 6265, ASVS V3/V7]. En-têtes de sécurité
[RFC 6797 HSTS, RFC 9111 Cache-Control: no-store, CSP]. Limitation de débit [RFC 6585 : 429].
"""
from __future__ import annotations

import dataclasses
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import contextlib
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import and_, case, delete, false, func, or_, select, update
from sqlalchemy.orm import Session as DbSession
from starlette.background import BackgroundTask

from . import attachments as att
from . import audit, inbox, routes_admin, routes_astreinte, routes_oidc, routes_ops, routes_isi, routes_parc, pris, routes_pdf, routes_politique, routes_reports, routes_suivi_client, routes_timestamp, routes_virustotal, routes_wazuh, routes_webauthn, routes_work, security
from . import analyse_llm, export_audit, modes, portee, projection, recherche, reglages, routes_llm, routes_portails, routes_regles, synchro, synchro_portail, taches, timestamping, wazuh_context
from .oidc import load_providers
from .bodylimit import BodyLimitMiddleware
from .config import Settings, mode_taches
from .db import Base, make_engine, make_session_factory, verrouiller_ligne
from . import __version__
from .ids import as_utc, bounded_input_date, rfc3339, utcnow
from .iodef import SEVERITE as IODEF_SEVERITE_MAP
from .iodef import STATUT as IODEF_STATUT_MAP
from .iodef import validate as iodef_validate
from .ingest import AlertRejected, ingest_alert
from .mitre import valid_technique
from .models import (
    LIFECYCLE, SEVERITIES, STATUSES, TLP, VERDICTS, ActionClient, ApiKey, Attachment, AuditEntry, Comment, CustodyEvent, MitreTechnique, RateHit,
    MesureEndiguement, NIVEAUX_CLASSIFICATION, RawAlert, Session, WebAuthnCredential, Tenant, Ticket, TicketEvent, User, tlp_initial,
    tlp_rang,
)
from .notify import immediat as notify_immediat
from .notify import send_pending
from .s3store import StorageError
from .sanitize import clean_html
from .sla import state as sla_state
from .severity import DOMMAGES, IMPORTANCES, gravite, is_rex_required, propose_dommages
from .models import TERMINAL_STATUSES as TERMINAL
from .workflow import TransitionError, _visible_text, check_transition, est_reouverture, rex_pending

SESSION_COOKIE = "keryx_session"
CSRF_COOKIE = "keryx_csrf"
PROBLEM = "application/problem+json"
IDLE_MINUTES = 30
GENERIC_LOGIN_ERROR = "Identifiant ou mot de passe incorrect, ou compte temporairement verrouillé."
SSO_ONLY_ERROR = "La connexion par mot de passe est désactivée : utilisez l'authentification unique (SSO)."
log = logging.getLogger("keryx")


# ---------------------------------------------------------------- erreurs RFC 9457
def problem(status: int, title: str, detail: str | None = None) -> JSONResponse:
    body: dict[str, Any] = {"type": "about:blank", "title": title, "status": status}
    if detail:
        body["detail"] = detail
    return JSONResponse(body, status_code=status, media_type=PROBLEM, headers={"Cache-Control": "no-store"})


MAX_VERSION_CHARS = 20_000
# Adresse d'une pièce citée dans un contenu riche (image insérée depuis l'éditeur).
EMBEDDED_ATTACHMENT = re.compile(r"/api/v1/attachments/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/content")


class RateLimiter:
    """Fenêtre glissante en mémoire, par clé. Suffisant pour un processus ; à mutualiser
    (Redis ou base) si plusieurs workers sont lancés."""

    def __init__(self, limit: int, window_s: int):
        self.limit, self.window = limit, window_s
        self.hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str, db: DbSession | None = None) -> bool:  # db : ignoré (même signature que DbRateLimiter)
        now = time.monotonic()
        if len(self.hits) > 5000:  # purge des clés expirées (identifiants choisis par l'appelant)
            for k in [k for k, v in self.hits.items() if not v or now - v[-1] > self.window]:
                del self.hits[k]
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True


class DbRateLimiter:
    """Même contrat que RateLimiter, mais le compte vit en base : plusieurs processus partagent la même limite.
    Approximatif sous forte concurrence (deux requêtes simultanées peuvent dépasser la limite d'une unité).

    Les routes passent la session de la requête (`db`) : le compte est écrit et validé dans cette session. Sur SQLite,
    elle tient déjà le verrou d'écriture dès sa première lecture (BEGIN IMMEDIATE) ; une seconde session attendrait ce
    verrou 15 s puis échouerait (erreur 500). Sans `db`, le limiteur ouvre sa propre session : à n'utiliser que si
    l'appelant n'a aucune transaction en cours."""

    def __init__(self, session_factory, name: str, limit: int, window_s: int):
        self.sf, self.name, self.limit, self.window = session_factory, name, limit, window_s
        self.calls = 0

    def allow(self, key: str, db: DbSession | None = None) -> bool:
        k = f"{self.name}:{key}"[:200]
        now = utcnow()
        own = db is None
        if own:
            db = self.sf()
        try:
            db.execute(delete(RateHit).where(RateHit.key == k, RateHit.ts < now - timedelta(seconds=self.window)))
            n = db.scalar(select(func.count()).select_from(RateHit).where(RateHit.key == k)) or 0
            ok = n < self.limit
            if ok:
                db.add(RateHit(key=k, ts=now))
            self.calls += 1
            if self.calls % 500 == 0:  # ménage global : plus rien de plus vieux qu'une heure
                db.execute(delete(RateHit).where(RateHit.ts < now - timedelta(hours=1)))
            db.commit()  # validé tout de suite : le passage compte même si la requête échoue ensuite
            return ok
        finally:
            if own:
                db.close()


def _reject_constant(name: str):
    raise ValueError(f"constante JSON interdite : {name}")


def _no_control_chars(v: str) -> str:
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError("caractères de contrôle interdits")
    return v


# ---------------------------------------------------------------- schémas
class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=120)
    password: str = Field(max_length=256)
    _u = field_validator("username")(_no_control_chars)

    @field_validator("username", mode="before")
    @classmethod
    def _strip_username(cls, v):
        # Un espace collé en début ou fin d'identifiant ne doit pas faire échouer la connexion.
        return v.strip() if isinstance(v, str) else v


class EnrollStartIn(BaseModel):
    activation_code: str = Field(min_length=8, max_length=64)


class EnrollIn(BaseModel):
    code: str = Field(max_length=12)
    new_password: str = Field(min_length=12, max_length=256)


class TotpIn(BaseModel):
    code: str | None = Field(default=None, max_length=12)
    recovery_code: str | None = Field(default=None, max_length=32)


class QualificationIn(BaseModel):
    verdict: str | None = None
    dommages: str | None = None
    importance: str | None = None
    impact: str | None = Field(default=None, max_length=5000)
    risque: str | None = Field(default=None, max_length=5000)
    tlp: str | None = None
    motif_tlp: str | None = Field(default=None, max_length=2000)   # TLP sous le plancher du client (manager, ADR-0033)
    niveau_classification: str | None = None                        # IGI 1300 / II 901 (PDIS IV.2.1.w)
    from_proposal: bool = False   # dommages retenus depuis la proposition affichée (ADR-0028), tracé au registre


MIN_REASON = 10   # longueur minimale du motif d'un faux positif
# Actions de l'équipe qui acquittent un ticket (ADR-0032). Une consultation, un commentaire ou une pièce n'en sont pas.
ACQUITTEMENT = frozenset({"prise_en_charge", "affectation", "statut", "qualification"})


class StatusIn(BaseModel):
    status: str
    reason: str | None = Field(default=None, max_length=1000)   # motif interne, exigé pour « faux_positif »


class CommentIn(BaseModel):
    body_html: str = Field(max_length=100_000)
    visible_client: bool = False


class BodyIn(BaseModel):
    body_html: str = Field(max_length=200_000)


class MitreIn(BaseModel):
    techniques: list[str] = Field(max_length=50)


class AssignIn(BaseModel):
    username: str | None = Field(default=None, max_length=120)


class SyntheseIn(BaseModel):
    compromission_initiale: datetime | None = None
    chronologie: str | None = Field(default=None, max_length=100_000)
    mode_operatoire: str | None = Field(default=None, max_length=100_000)
    perimetre: str | None = Field(default=None, max_length=100_000)
    rex_html: str | None = Field(default=None, max_length=100_000)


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
    ingest_fail_limiter = limiter("ingest_fail", 20, 60)
    ingest_limiter = limiter("ingest", 600, 60)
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

    def collecteur(db, t: Ticket) -> str | None:
        """Manager Wazuh qui a transmis l'alerte (PDIS IV.2.1.w) : même calcul que la projection client."""
        return projection.collecteur(db, t)

    def event(db, t: Ticket, user: User, action: str, details: dict, visible_client: bool = False):
        if action in ACQUITTEMENT and user.role in ("analyst", "manager") and t.acquitted_at is None:
            t.acquitted_at, t.acquitted_by = utcnow(), user.username      # première action humaine (ADR-0032)
        db.add(TicketEvent(ticket_id=t.id, actor=user.username, action=action, details=details,
                           visible_client=visible_client))
        audit.record(db, user.username, f"ticket.{action}", "ticket", t.ref, t.tenant_id, details)

    def _lock(user: User) -> None:
        user.locked_until = utcnow() + timedelta(minutes=settings.lockout_minutes)
        user.failed_attempts = 0

    def sso_only(user: User) -> bool:
        """SSO obligatoire (KERYX_OIDC_ENFORCE) : seul l'Admin garde une authentification locale [ADR-0017]."""
        return bool(settings.oidc_enforce and oidc_providers and user.role != "admin")

    # ---------------------------------------------------------------- santé
    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    # ---------------------------------------------------------------- authentification
    @app.post("/api/v1/auth/login")
    def login(body: LoginIn, request: Request, response: Response, db: DbSession = Depends(get_db)):
        ip = client_ip(request)
        if not login_ip_limiter.allow(ip, db) or not login_user_limiter.allow(body.username.lower(), db):
            raise HTTPException(429, "Trop de tentatives, réessayez plus tard.")
        now = utcnow()
        db.execute(delete(Session).where(Session.expires_at < now))  # ménage des sessions expirées
        user = db.scalars(select(User).where(User.username == body.username)).first()
        locked = bool(user and user.locked_until and as_utc(user.locked_until) > now)
        # Toujours une vérification Argon2 (même durée que l'identifiant existe ou non).
        inutilisable = bool(user and user.password_hash == projection.INUTILISABLE)
        ok = security.verify_password(user.password_hash if user and not inutilisable else None, body.password)
        if inutilisable and settings.mode == modes.PORTAIL and not user.enrolled:
            # Compte client activé depuis la console (ADR-0037) : le code d'activation, remis hors bande, sert de mot de
            # passe temporaire ; le client choisit le sien à l'enrôlement, sur le portail seulement.
            ok = bool(user.enroll_code_hash and user.enroll_code_expires and as_utc(user.enroll_code_expires) > now
                      and hmac.compare_digest(user.enroll_code_hash, security.sha256(body.password.strip())))
        # Mode console ou portail (ADR-0027) : un rôle qui ne se connecte pas ici reçoit la même réponse qu'un mauvais
        # mot de passe (l'existence du compte n'est pas révélée).
        ok = ok and modes.role_admis(settings.mode, user.role)
        if not user or not user.active or locked or not ok:
            # Pas de verrouillage sur le mot de passe (sinon n'importe qui bloquerait un compte) :
            # la limitation par identifiant et par IP freine la force brute.
            audit.record(db, body.username, "auth.login_failed", "user", user.id if user else None, None,
                         {"ip": ip, "locked": locked})
            commit(db)
            raise HTTPException(401, GENERIC_LOGIN_ERROR)
        if sso_only(user):
            # SSO obligatoire (seul l'Admin garde le mot de passe local, accès de secours) : annoncé après la vérification
            # du mot de passe pour ne pas révéler l'existence des comptes. Aucune session intermédiaire n'est ouverte,
            # que le compte soit enrôlé ou non : l'enrôlement local donnerait sinon une session complète sans SSO.
            audit.record(db, user.username, "auth.local_login_refused", "user", user.id, None, {"ip": ip})
            commit(db)
            raise HTTPException(403, SSO_ONLY_ERROR)
        token = security.new_token()
        db.add(Session(token_hash=security.sha256(token), user_id=user.id, stage="password",
                       csrf_token=security.new_token(), expires_at=now + timedelta(minutes=5)))
        audit.record(db, user.username, "auth.password_ok", "user", user.id, None, {"ip": ip})
        commit(db)
        _set_cookie(response, SESSION_COOKIE, token, settings, http_only=True, max_age=300)
        has_key = bool(db.scalars(select(WebAuthnCredential.id).where(WebAuthnCredential.user_id == user.id).limit(1)).first())
        return {"next": "totp" if user.enrolled else "enroll", "webauthn": has_key and user.enrolled}

    def count_second_factor_failure(db: DbSession, user: User, ip: str) -> None:
        """Échec du second facteur (TOTP, code de secours ou clé de sécurité) : compte, verrouille, journalise."""
        failures = db.execute(update(User).where(User.id == user.id)
                              .values(failed_attempts=User.failed_attempts + 1)
                              .returning(User.failed_attempts)).scalar_one()
        db.refresh(user)
        audit.record(db, user.username, "auth.totp_failed", "user", user.id, None, {"ip": ip})
        if failures >= settings.max_failed_logins:
            _lock(user)
            db.execute(delete(Session).where(Session.user_id == user.id, Session.stage == "password"))
            # PDIS IV.3.9.c (vérifié par la trame) : le verrouillage suite à des échecs a sa propre entrée.
            audit.record(db, "keryx", "auth.account_locked", "user", user.id, None,
                         {"compte": user.username, "ip": ip, "echecs": failures, "minutes": settings.lockout_minutes})
        commit(db)

    def promote(db: DbSession, s: Session, user: User, response: Response, ip: str, method: str) -> dict:
        """Élève une session « mot de passe » en session complète (rotation du jeton : anti-fixation)."""
        db.delete(s)
        return open_session(db, user, response, ip, method)

    def open_session(db: DbSession, user: User, response: Response, ip: str, method: str,
                     sso: tuple[str, str, str | None] | None = None) -> dict:
        """Ouvre une session complète neuve (jeton neuf, CSRF neuf) et pose les cookies.
        `sso` = (fournisseur, jeton d'identité, sid) : jeton conservé chiffré pour la déconnexion unique ; « sid » pour
        la déconnexion demandée par le fournisseur (canal arrière)."""
        if not modes.role_admis(settings.mode, user.role):     # SSO, clé de sécurité : même contrôle qu'au mot de passe
            audit.record(db, user.username, "auth.mode_refused", "user", user.id, None, {"ip": ip, "mode": settings.mode})
            commit(db)
            raise HTTPException(403, "Ce compte ne se connecte pas sur cette instance.")
        token, csrf = security.new_token(), security.new_token()
        th = security.sha256(token)
        db.add(Session(token_hash=th, user_id=user.id, stage="full", csrf_token=csrf,
                       sso_provider=sso[0] if sso else None,
                       sso_id_token=box.encrypt(sso[1], f"sso:{th}") if sso else None,
                       sso_sid=(sso[2] or None) if sso else None,
                       expires_at=utcnow() + timedelta(hours=settings.session_hours)))
        user.failed_attempts = 0
        user.last_login_at = utcnow()
        audit.record(db, user.username, "auth.login_success", "user", user.id, None, {"ip": ip, "method": method})
        commit(db)
        max_age = settings.session_hours * 3600
        _set_cookie(response, SESSION_COOKIE, token, settings, http_only=True, max_age=max_age)
        _set_cookie(response, CSRF_COOKIE, csrf, settings, http_only=False, max_age=max_age)
        return {"csrf_token": csrf, "role": user.role, "display_name": user.display_name,
                "recovery_codes_left": len(user.recovery_codes or [])}

    def enrolling_user(request: Request, db: DbSession) -> tuple[Session, User, str]:
        ip = client_ip(request)
        s = _session_from_cookie(request, db)
        if s is None or s.stage != "password":
            raise HTTPException(401, "Étape mot de passe requise.")
        user = db.get(User, s.user_id)
        if user is None or not user.active or user.enrolled:
            raise HTTPException(409, "Aucun enrôlement en attente pour ce compte.")
        if sso_only(user):
            # SSO obligatoire : pas d'enrôlement local pour un compte non Admin (il ouvrirait une session complète).
            db.delete(s)
            audit.record(db, user.username, "auth.local_login_refused", "user", user.id, None, {"ip": ip, "etape": "enrolement"})
            commit(db)
            raise HTTPException(403, SSO_ONLY_ERROR)
        if not login_ip_limiter.allow(ip, db) or not login_user_limiter.allow(user.username.lower(), db):
            raise HTTPException(429, "Trop de tentatives, réessayez plus tard.")
        return s, user, ip

    @app.post("/api/v1/auth/enroll/start")
    def enroll_start(body: EnrollStartIn, request: Request, db: DbSession = Depends(get_db)):
        """Première connexion : le secret TOTP est généré ici et montré à son seul titulaire, qui prouve son
        identité par le code d'activation reçu hors de l'Admin (le mot de passe temporaire ne suffit pas)."""
        s, user, ip = enrolling_user(request, db)
        ok = (user.enroll_code_hash and user.enroll_code_expires and as_utc(user.enroll_code_expires) > utcnow()
              and hmac.compare_digest(user.enroll_code_hash, security.sha256(body.activation_code.strip())))
        if not ok:
            audit.record(db, user.username, "auth.enroll_code_invalid", "user", user.id, None, {"ip": ip})
            commit(db)
            raise HTTPException(401, "Code d'activation invalide ou expiré.")
        secret = security.new_totp_secret()
        user.totp_secret = box.encrypt(secret, f"totp:{user.id}")
        audit.record(db, user.username, "auth.enroll_start", "user", user.id)
        commit(db)
        return {"totp_uri": security.totp_uri(secret, user.username), "totp_secret": secret}

    @app.post("/api/v1/auth/enroll/finish")
    def enroll_finish(body: EnrollIn, request: Request, response: Response, db: DbSession = Depends(get_db)):
        s, user, ip = enrolling_user(request, db)
        if not user.totp_secret:
            raise HTTPException(409, "Démarrer l'enrôlement avant de le valider.")
        step = security.verify_totp(box.decrypt(user.totp_secret, f"totp:{user.id}"), body.code, None)
        if step is None:
            audit.record(db, user.username, "auth.enroll_failed", "user", user.id, None, {"ip": ip})
            commit(db)
            raise HTTPException(401, "Code de vérification invalide.")
        if security.verify_password(user.password_hash, body.new_password):
            raise HTTPException(422, "Choisissez un mot de passe différent du mot de passe temporaire.")
        user.password_hash = security.hash_password(body.new_password)
        plain, hashed = security.new_recovery_codes()
        user.recovery_codes, user.last_totp_step, user.enrolled = hashed, step, True
        user.enroll_code_hash = user.enroll_code_expires = None  # usage unique
        audit.record(db, user.username, "auth.enroll_done", "user", user.id)
        out = promote(db, s, user, response, ip, "enrollment")
        return {**out, "recovery_codes": plain}  # affichés une seule fois

    @app.post("/api/v1/auth/totp")
    def totp(body: TotpIn, request: Request, response: Response, db: DbSession = Depends(get_db)):
        ip = client_ip(request)
        s = _session_from_cookie(request, db)
        if s is None or s.stage != "password":
            raise HTTPException(401, "Étape mot de passe requise.")
        user = db.get(User, s.user_id)
        if user is None or not user.active:
            raise HTTPException(401, "Étape mot de passe requise.")
        if not login_ip_limiter.allow(ip, db) or not login_user_limiter.allow(user.username.lower(), db):
            raise HTTPException(429, "Trop de tentatives, réessayez plus tard.")
        if not user.enrolled:
            raise HTTPException(401, "Enrôlement de la double authentification requis.")
        if sso_only(user):  # SSO imposé pendant qu'une session intermédiaire existait encore
            db.delete(s)
            audit.record(db, user.username, "auth.local_login_refused", "user", user.id, None, {"ip": ip, "etape": "totp"})
            commit(db)
            raise HTTPException(403, SSO_ONLY_ERROR)
        if user.locked_until and as_utc(user.locked_until) > utcnow():
            # Verrouillé : aucune session intermédiaire ne doit permettre de continuer.
            db.execute(delete(Session).where(Session.user_id == user.id, Session.stage == "password"))
            audit.record(db, user.username, "auth.totp_while_locked", "user", user.id, None, {"ip": ip})
            commit(db)
            raise HTTPException(401, GENERIC_LOGIN_ERROR)
        ok, method = False, None
        if body.code:
            step = security.verify_totp(box.decrypt(user.totp_secret, f"totp:{user.id}"), body.code,
                                        user.last_totp_step)
            if step is not None:
                user.last_totp_step, ok, method = step, True, "totp"
        elif body.recovery_code:
            remaining = security.use_recovery_code(user.recovery_codes or [], body.recovery_code)
            if remaining is not None:
                user.recovery_codes, ok, method = remaining, True, "recovery_code"
        if not ok:
            count_second_factor_failure(db, user, ip)
            raise HTTPException(401, "Code de vérification invalide.")
        return promote(db, s, user, response, ip, method)

    @app.post("/api/v1/auth/logout")
    def logout(request: Request, response: Response, user: User = Depends(current_user),
               db: DbSession = Depends(get_db)):
        s = _session_from_cookie(request, db)
        redirect = None
        if s:
            if s.sso_provider and s.sso_id_token and getattr(ctx, "sso_logout_url", None):
                # Déconnexion unique : la session du fournisseur d'identité se ferme aussi (OIDC RP-Initiated Logout)
                try:
                    redirect = ctx.sso_logout_url(s.sso_provider, box.decrypt(s.sso_id_token, f"sso:{s.token_hash}"))
                except Exception:  # noqa: BLE001 - la déconnexion locale ne doit jamais échouer
                    log.exception("Déconnexion unique impossible")
            db.delete(s)
        audit.record(db, user.username, "auth.logout", "user", user.id, None, {"sso": bool(redirect)})
        commit(db)
        response.delete_cookie(SESSION_COOKIE, path="/")
        response.delete_cookie(CSRF_COOKIE, path="/")
        return {"status": "ok", "redirect": redirect}

    @app.get("/api/v1/me")
    def me(request: Request, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        s = _session_from_cookie(request, db)
        return {"username": user.username, "display_name": user.display_name, "role": user.role,
                "csrf_token": s.csrf_token if s else None,
                # « virustotal » : interrupteur d'instance ET rôle de l'équipe (ADR-0022) ; faux pour le client et l'Admin,
                # l'interface ne leur montre alors rien de cette fonction.
                "features": {"timestamping": bool(settings.tsa_url),
                             "virustotal": bool(settings.virustotal_enabled and user.role in ("analyst", "manager")),
                             "analyse_llm": bool(settings.llm_actif and user.role in ("analyst", "manager"))},
                # Session ouverte par SSO : la double authentification est alors celle du fournisseur d'identité, que
                # Keryx ne constate pas lui-même (l'interface n'affiche « 2FA active » que pour une session locale).
                "sso": bool(s and s.sso_provider),
                "clients": [{"key": t.key, "name": t.name} for t in user.tenants],
                # Manager affecté à tous les clients : lui seul écrit les objets communs (ADR-0041, décision 2).
                # L'interface s'en sert pour désactiver l'action ; le contrôle reste fait par le serveur.
                "tous_clients": bool(user.role == "manager" and couvre_tous_les_clients(db, user))}

    # ---------------------------------------------------------------- ingestion Wazuh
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
            if not ingest_limiter.allow(key.id, db):
                raise HTTPException(429, "Débit d'ingestion dépassé.")
            key.last_used_at = utcnow()
            db.commit()
            return key.id, key.tenant_id, key.name
        finally:
            db.close()

    def _ingest_sync(raw: bytes, tenant_id: str, key_name: str) -> JSONResponse:
        try:
            alert = json.loads(raw, parse_constant=_reject_constant)
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise HTTPException(400, "Le corps n'est pas un JSON valide.")
        db = portee.session_systeme(SessionLocal, "ingestion")
        try:
            tenant = db.get(Tenant, tenant_id)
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

    # ---------------------------------------------------------------- tickets
    def proposition(db: DbSession, t: Ticket) -> dict | None:
        """Gravité proposée tant que les dommages ne sont pas qualifiés (ADR-0028) ; rien sur un ticket clos."""
        if t.dommages or t.status not in ("nouveau", "en_evaluation", "en_reponse"):
            return None
        grid = db.get(Tenant, t.tenant_id).severity_grid
        d = propose_dommages(t.criticite_initiale, t.importance, grid)
        return {"dommages": d, "gravite": gravite(d, t.importance, grid), "criticite": t.criticite_initiale} if d else None

    def ticket_summary(t: Ticket, tenants: dict[str, Tenant], users: dict[str, User] | None = None,
                       with_sla: bool = True) -> dict[str, Any]:
        out = _ticket_summary(t, tenants, users)
        if with_sla:  # échéances et politique internes : jamais montrées au client
            out.update(sla_state(t, tenants.get(t.tenant_id)))
            # Plancher TLP du client : la file de l'équipe ne montre le marquage que s'il en diffère.
            out["tlp_plancher"] = tenants[t.tenant_id].tlp_plancher if t.tenant_id in tenants else None
        return out

    def _ticket_summary(t: Ticket, tenants: dict[str, Tenant], users: dict[str, User] | None = None) -> dict[str, Any]:
        return {
            "ref": t.ref, "title": t.title,
            "client": tenants[t.tenant_id].name if t.tenant_id in tenants else None,
            "client_key": tenants[t.tenant_id].key if t.tenant_id in tenants else None,
            "status": t.status, "criticite_initiale": t.criticite_initiale, "gravite": t.gravite,
            "tlp": t.tlp, "mitre": [m["id"] for m in t.mitre], "mitre_source": t.mitre_source,
            "occurrences": t.occurrences, "detected_at": rfc3339(t.detected_at),
            "last_seen_at": rfc3339(t.last_seen_at),
            # Contexte affiché sous le titre dans la file.
            "rule_id": t.rule_id, "agent_name": t.agent_name, "agent_ip": t.agent_ip,
            "titre_client": t.titre_client, "updated_at": rfc3339(t.updated_at),
            "assignee": (users or {}).get(t.assignee_id).display_name if users and t.assignee_id in users else None,
            "rex_en_attente": rex_pending(t.status, t.rex_required), "crisis": t.crisis,
        }

    OPEN_STATUSES = ("nouveau", "en_evaluation", "en_reponse")

    def critical_unassigned_cond():
        """Ticket ouvert, gravité qualifiée ou à défaut criticité initiale Critique, sans assigné."""
        return and_(Ticket.status.in_(OPEN_STATUSES), Ticket.assignee_id.is_(None),
                    func.coalesce(Ticket.gravite, Ticket.criticite_initiale) == "Critique")

    def a_decider_cond():
        """Réponse attendue du client : une mesure d'endiguement proposée à décider ou une action demandée à faire."""
        return or_(Ticket.id.in_(select(MesureEndiguement.ticket_id).where(MesureEndiguement.etat == "proposee")),
                   Ticket.id.in_(select(ActionClient.ticket_id).where(ActionClient.etat == "a_faire")))

    def awaiting_client_cond():
        """Ticket ouvert dont le dernier message visible du client vient de l'équipe : le client n'a pas répondu depuis.
        Un ticket sans aucun message visible du client n'en fait pas partie (rien n'a été demandé au client)."""
        last_author = (select(Comment.author_id)
                       .where(Comment.ticket_id == Ticket.id, projection.visible(Comment))
                       .order_by(Comment.created_at.desc(), Comment.id.desc()).limit(1).correlate(Ticket).scalar_subquery())
        last_role = select(User.role).where(User.id == last_author).scalar_subquery()
        return and_(Ticket.status.in_(OPEN_STATUSES), last_role != "client")

    def incomplete_cond():
        """Dossier incomplet : en réponse ou clôturé (avant retour d'expérience), il manque la gravité qualifiée, un
        assigné ou l'un des trois champs de la synthèse (chronologie, mode opératoire, périmètre). Le verdict ne compte
        pas : le passage en réponse l'exige déjà. Les statuts « nouveau » et « en évaluation » en sont exclus, leur
        dossier est en cours de constitution par nature."""
        vide = lambda col: or_(col.is_(None), col == "")  # noqa: E731
        return and_(Ticket.status.in_(("en_reponse", "cloture")),
                    or_(Ticket.dommages.is_(None), Ticket.assignee_id.is_(None), vide(Ticket.chronologie),
                        vide(Ticket.mode_operatoire), vide(Ticket.perimetre)))

    @app.get("/api/v1/tickets")
    def list_tickets(status: str | None = Query(default=None, max_length=200), client: str | None = None,
                     rex_en_attente: bool = False, awaiting_client: bool = False, incomplete: bool = False,
                     critical_unassigned: bool = False, a_decider: bool = False,
                     q: str | None = Query(default=None, max_length=200), assignee: str | None = None,
                     overdue: bool = False, crisis: bool = False, severity: str | None = Query(default=None, max_length=20),
                     sort: str = "created", order: str = "desc",
                     limit: int = 100, offset: int = 0,
                     user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """File des tickets. `status` accepte plusieurs statuts séparés par des virgules (« à qualifier » = nouveau et
        en évaluation) ; `severity` filtre sur la gravité qualifiée ou, à défaut, sur la criticité initiale ; les tris
        `criticite` et `gravite` suivent l'ordre métier Critique > Élevée > Moyenne > Faible, pas l'ordre alphabétique.
        `critical_unassigned`, `awaiting_client` et `incomplete` : vues de priorisation de l'équipe (ADR-0025), refusées
        au client. Tri `echeance` (équipe seulement) : échéance de qualification ou de résolution la plus proche d'abord,
        dépassées en tête, tickets sans échéance (clos) à la fin."""
        limit, offset = max(1, min(limit, 500)), max(0, offset)
        if user.role == "admin":
            raise HTTPException(403, "Le rôle Admin n'a pas accès au contenu des tickets.")
        if (awaiting_client or incomplete or critical_unassigned or sort == "echeance") and user.role == "client":
            raise HTTPException(403, "Ces vues sont réservées à l'équipe du SOC.")
        tenants = {t.id: t for t in user.tenants}
        ids = list(tenants)
        if client:
            ids = [i for i, t in tenants.items() if t.key == client.upper()]
        # Rang d'une gravité : Faible = 1 … Critique = 4 ; 0 quand elle n'est pas encore fixée (gravité avant qualification).
        rank = lambda col: case({s: i for i, s in enumerate(SEVERITIES, start=1)}, value=col, else_=0)  # noqa: E731
        sort_cols = {"created": Ticket.created_at, "updated": Ticket.updated_at, "detected": Ticket.detected_at,
                     "ref": Ticket.seq, "status": Ticket.status, "occurrences": Ticket.occurrences,
                     "criticite": rank(Ticket.criticite_initiale), "gravite": rank(Ticket.gravite)}
        if (sort not in sort_cols and sort != "echeance") or order not in ("asc", "desc"):
            raise HTTPException(422, f"Tri attendu parmi : {', '.join([*sort_cols, 'echeance'])} ; ordre asc ou desc.")
        if severity and severity not in SEVERITIES:
            raise HTTPException(422, f"Gravité attendue parmi : {', '.join(SEVERITIES)}.")
        col = sort_cols.get(sort, Ticket.created_at)
        query = select(Ticket).where(Ticket.tenant_id.in_(ids)).order_by(col.asc() if order == "asc" else col.desc(),
                                                                       Ticket.id.desc())
        statuses = [s.strip() for s in (status or "").split(",") if s.strip()]
        if statuses:
            query = query.where(Ticket.status.in_(statuses))
        if severity:
            query = query.where(func.coalesce(Ticket.gravite, Ticket.criticite_initiale) == severity)
        if rex_en_attente:
            query = query.where(Ticket.status == "cloture", Ticket.rex_required.is_(True))
        if crisis:
            query = query.where(Ticket.crisis.is_(True))
        if critical_unassigned:
            query = query.where(critical_unassigned_cond())
        if a_decider:
            query = query.where(a_decider_cond())
        if awaiting_client:
            query = query.where(awaiting_client_cond())
        if incomplete:
            query = query.where(incomplete_cond())
        if assignee == "me":
            query = query.where(Ticket.assignee_id == user.id)
        elif assignee == "none":
            query = query.where(Ticket.assignee_id.is_(None))
        elif assignee:
            aid = db.scalar(select(User.id).where(User.username == assignee[:120]))
            query = query.where(Ticket.assignee_id == aid) if aid else query.where(false())
        if q and q.strip():
            # Texte libre ou champ précis (ip:, hote:, agent:, regle:, compte:, hash:, domaine:, ref:) ; alertes brutes et
            # commentaires internes pour l'équipe seulement (keryx/recherche.py).
            cond = recherche.condition(q, equipe=user.role != "client")
            if cond is not None:
                query = query.where(cond)
        if sort == "echeance" or (overdue and user.role != "client"):
            # Échéances calculées par client (cibles propres à chacun) : tri et filtre faits ici, puis la page.
            rows = []
            for t in db.scalars(query).all():
                st = sla_state(t, tenants.get(t.tenant_id))
                if overdue and not st["overdue"]:
                    continue
                dues = [d for d in (st["due_qualification"], st["due_resolution"]) if d]
                rows.append((min(dues) if dues else None, t))
            if sort == "echeance":
                pending = sorted((r for r in rows if r[0]), key=lambda r: r[0], reverse=(order == "desc"))
                rows = pending + [r for r in rows if not r[0]]
            total, tickets = len(rows), [t for _, t in rows[offset:offset + limit]]
        else:
            total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
            tickets = db.scalars(query.limit(limit).offset(offset)).all()
        assignee_ids = {t.assignee_id for t in tickets if t.assignee_id}
        users = {u.id: u for u in db.scalars(select(User).where(User.id.in_(assignee_ids)))} if assignee_ids else {}
        audit.record(db, user.username, "ticket.list", None, None, None, {"count": len(tickets)})
        commit(db)
        items = [ticket_summary(t, tenants, users, with_sla=user.role != "client") for t in tickets]
        if user.role == "client" and tickets:
            # Portail client : ce qui attend sa réponse, ticket par ticket (mesures à décider, actions à faire).
            ids_page = [t.id for t in tickets]
            attente = set(db.scalars(select(MesureEndiguement.ticket_id).where(
                MesureEndiguement.ticket_id.in_(ids_page), MesureEndiguement.etat == "proposee")))
            attente |= set(db.scalars(select(ActionClient.ticket_id).where(
                ActionClient.ticket_id.in_(ids_page), ActionClient.etat == "a_faire")))
            for t, it in zip(tickets, items, strict=True):
                it["a_decider"] = t.id in attente
        return {"items": items,
                "limit": limit, "offset": offset,
                "total": total}

    @app.get("/api/v1/tickets/counts")
    def ticket_counts(client: str | None = Query(default=None, max_length=16),
                      user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Compteurs de la file pour l'équipe (cartes de synthèse) : tickets par statut, tickets ouverts par gravité
        (qualifiée ou, à défaut, criticité initiale), en retard, retours d'expérience en attente. Mêmes clients que la
        liste [PDIS IV.3.8.g]. Ce ne sont que des nombres : le relevé périodique de la file n'ajoute pas d'entrée au
        journal d'audit ; la lecture de la liste, elle, reste tracée (`ticket.list`)."""
        require_role(user, "analyst", "manager")   # ni l'Admin (aucun accès aux tickets), ni le client (pas d'échéances internes)
        tenants = {t.id: t for t in user.tenants}
        ids = [i for i, t in tenants.items() if not client or t.key == client.upper()]
        mine = Ticket.tenant_id.in_(ids)
        open_statuses = ("nouveau", "en_evaluation", "en_reponse")
        by_status = dict(db.execute(select(Ticket.status, func.count()).where(mine).group_by(Ticket.status)).all())
        severity = func.coalesce(Ticket.gravite, Ticket.criticite_initiale)
        by_severity = dict(db.execute(select(severity, func.count()).where(mine, Ticket.status.in_(open_statuses))
                                      .group_by(severity)).all())
        rex = db.scalar(select(func.count()).select_from(Ticket).where(mine, Ticket.status == "cloture",
                                                                       Ticket.rex_required.is_(True))) or 0
        overdue = sum(1 for t in db.scalars(select(Ticket).where(mine, Ticket.status.in_(open_statuses)))
                      if sla_state(t, tenants.get(t.tenant_id))["overdue"])
        critical_unassigned = db.scalar(select(func.count()).select_from(Ticket).where(mine, critical_unassigned_cond())) or 0
        awaiting = db.scalar(select(func.count()).select_from(Ticket).where(mine, awaiting_client_cond())) or 0
        incomplete_n = db.scalar(select(func.count()).select_from(Ticket).where(mine, incomplete_cond())) or 0
        return {"total": sum(by_status.values()), "by_status": {s: by_status.get(s, 0) for s in STATUSES},
                "open_by_severity": {s: by_severity.get(s, 0) for s in SEVERITIES},
                "overdue": overdue, "rex_en_attente": rex, "critical_unassigned": critical_unassigned,
                "awaiting_client": awaiting, "incomplete": incomplete_n}

    def attachment_view(a: Attachment) -> dict:
        return {"id": a.id, "kind": a.kind, "filename": a.filename, "content_type": a.content_type, "size": a.size,
                "sha256": a.sha256, "description": a.description, "collected_at": rfc3339(a.collected_at),
                "method": a.method, "sensitivity": a.sensitivity, "location": a.location,
                "scan_status": a.scan_status, "scan_detail": a.scan_detail, "lifecycle": a.lifecycle,
                "visible_client": a.visible_client, "created_at": rfc3339(a.created_at)}

    # Fiche d'un ticket : les commentaires et l'historique les plus récents, les plus anciens à la demande. Un ticket
    # rattache chaque alerte répétée (événement « occurrence ») : son historique peut compter des milliers d'entrées.
    FICHE_COMMENTS, FICHE_EVENTS = 50, 100

    def latest(db: DbSession, model, t: Ticket, is_client: bool, limit: int | None, before: str | None = None,
               sans_occurrences: bool = False):
        """Entrées les plus récentes d'un ticket (commentaires ou événements), du plus ancien au plus récent, et nombre
        d'entrées plus anciennes. `before` : identifiant de la plus ancienne déjà affichée (pagination par curseur,
        stable quand de nouvelles entrées arrivent). Le client ne voit que ce qui lui est destiné."""
        when = Comment.created_at if model is Comment else TicketEvent.ts
        q = select(model).where(model.ticket_id == t.id)
        if is_client:
            q = q.where(projection.visible(model))          # projection client (ADR-0027)
        if sans_occurrences:
            q = q.where(TicketEvent.action != "occurrence")
        if before:
            pivot = db.scalars(q.where(model.id == before[:64])).first()
            if pivot is None:
                raise HTTPException(404, "Entrée inconnue.")
            pivot_at = pivot.created_at if model is Comment else pivot.ts
            q = q.where(or_(when < pivot_at, and_(when == pivot_at, model.id < pivot.id)))
        ordered = q.order_by(when.desc(), model.id.desc())
        rows = list(reversed(db.scalars(ordered if limit is None else ordered.limit(limit)).all()))
        older = 0
        if rows and limit is not None and len(rows) == limit:
            first = rows[0]
            first_at = first.created_at if model is Comment else first.ts
            older = db.scalar(select(func.count()).select_from(
                q.where(or_(when < first_at, and_(when == first_at, model.id < first.id))).subquery()))
        return rows, older

    def comment_views(db: DbSession, comments: list) -> list[dict]:
        ids = {c.author_id for c in comments}
        authors = {u.id: u for u in db.scalars(select(User).where(User.id.in_(ids)))} if ids else {}
        return [{"id": c.id, "author": authors[c.author_id].display_name if c.author_id in authors else "?",
                 "body_html": c.body_html, "visible_client": c.visible_client, "created_at": rfc3339(c.created_at),
                 "source": c.source}
                for c in comments]

    def event_views(events: list) -> list[dict]:
        return [{"id": e.id, "ts": rfc3339(e.ts), "actor": e.actor, "action": e.action, "details": e.details} for e in events]

    @app.get("/api/v1/tickets/{ref}/comments")
    def older_comments(ref: str, before: str = Query(max_length=64), limit: int = FICHE_COMMENTS,
                       user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        t = load_ticket(db, user, ref)
        rows, older = latest(db, Comment, t, user.role == "client", max(1, min(limit, 200)), before)
        return {"items": comment_views(db, rows), "older": older}

    @app.get("/api/v1/tickets/{ref}/events")
    def older_events(ref: str, before: str = Query(max_length=64), limit: int = FICHE_EVENTS,
                     user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        t = load_ticket(db, user, ref)
        rows, older = latest(db, TicketEvent, t, user.role == "client", max(1, min(limit, 200)), before)
        return {"items": event_views(rows), "older": older}

    @app.get("/api/v1/tickets/{ref}")
    def get_ticket(ref: str, complet: bool = False, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """`complet` : tous les commentaires et tout le registre des actions (rapports imprimables). Les occurrences
        d'alerte (une par alerte répétée, des milliers possibles) n'y sont pas détaillées : `occurrences_resume` en donne le
        nombre, la première et la dernière."""
        t = load_ticket(db, user, ref)
        is_client = user.role == "client"
        comments, comments_older = latest(db, Comment, t, is_client, None if complet else FICHE_COMMENTS)
        events, events_older = latest(db, TicketEvent, t, is_client, None if complet else FICHE_EVENTS,
                                      sans_occurrences=complet)
        occurrences = None
        if complet:
            q = select(func.count(), func.min(TicketEvent.ts), func.max(TicketEvent.ts)).where(
                TicketEvent.ticket_id == t.id, TicketEvent.action == "occurrence")
            if is_client:
                q = q.where(projection.visible(TicketEvent))
            n, premiere, derniere = db.execute(q).one()
            occurrences = {"nombre": n or 0, "premiere": rfc3339(premiere), "derniere": rfc3339(derniere)}
        aq = select(Attachment).where(Attachment.ticket_id == t.id)
        atts = db.scalars((aq.where(projection.visible(Attachment)) if is_client else aq).order_by(Attachment.created_at)).all()
        author_ids = {t.assignee_id} if t.assignee_id else set()
        authors = {u.id: u for u in db.scalars(select(User).where(User.id.in_(author_ids)))} if author_ids else {}
        out = ticket_summary(t, {x.id: x for x in user.tenants}, authors, with_sla=not is_client)
        out.update({
            "body_html": t.body_html, "verdict": t.verdict, "dommages": t.dommages, "importance": t.importance,
            "impact": t.impact, "risque": t.risque, "rex_required": t.rex_required,
            "rule": {"id": t.rule_id, "level": t.rule_level, "description": t.rule_description, "groups": t.rule_groups,
                     "version": t.rule_version},
            "niveau_classification": t.niveau_classification, "collecteur": collecteur(db, t),
            **routes_suivi_client.vue_suivi(db, t),
            "mesures": pris.mesures(db, t),          # endiguement (PRIS VI.5.4) : le client les voit et les décide
            "agent": {"id": t.agent_id, "name": t.agent_name, "ip": t.agent_ip},
            "mitre_detail": t.mitre, "classification": t.classification,
            "isi": t.isi if not is_client else None,
            "attachment_max_mb": db.get(Tenant, t.tenant_id).max_attachment_mb or 20,
            "severity_hint": {d: gravite(d, t.importance, db.get(Tenant, t.tenant_id).severity_grid) for d in DOMMAGES}
            if not is_client else None,
            "proposition": proposition(db, t) if not is_client else None,
            "comments": comment_views(db, comments), "comments_older": comments_older,
            "events": event_views(events), "events_older": events_older,
            **({"occurrences_resume": occurrences} if complet else {}),
            "attachments": [attachment_view(a) for a in atts],
        })
        if not is_client:
            # Identifiant de l'assigné (le nom affiché n'est pas unique) : sert au sélecteur d'affectation de l'équipe.
            assignee = authors.get(t.assignee_id) if t.assignee_id else None
            out["assignee_username"] = assignee.username if assignee else None
            out["assignee_active"] = bool(assignee and assignee.active)
            out["raw_alerts"] = len(db.scalars(select(RawAlert.id).where(RawAlert.ticket_id == t.id)).all())
            # Horloges (ADR-0028) : « détecté » vient du manager Wazuh, « reçu » de l'horloge de Keryx. Un délai négatif
            # veut dire que l'horloge du manager est en avance sur celle de Keryx.
            out["received_at"] = rfc3339(t.created_at)
            out["tlp_plancher"] = db.get(Tenant, t.tenant_id).tlp_plancher     # politique du client (ADR-0033)
            out["pris"] = t.pris or {}                 # réponse aux incidents (PRIS), pour l'équipe seulement
            # Acquittement (ADR-0032) : délai depuis la détection Wazuh jusqu'à la première action humaine.
            out["acquitted_at"] = rfc3339(t.acquitted_at)
            out["acquitted_by"] = t.acquitted_by
            out["acquittement_s"] = (int((as_utc(t.acquitted_at) - as_utc(t.detected_at)).total_seconds())
                                     if t.acquitted_at else None)
            out["reception_delay_s"] = int((as_utc(t.created_at) - as_utc(t.detected_at)).total_seconds())
            out["synthese"] = {"compromission_initiale": rfc3339(t.compromission_initiale),
                               "chronologie": t.chronologie, "mode_operatoire": t.mode_operatoire,
                               "perimetre": t.perimetre, "rex_html": t.rex_html}
            # Contexte Wazuh (ADR-0021) : lien vers l'alerte et lecture de l'indexeur, pour l'équipe seulement. La clé
            # est absente pour le client, et absente pour tous tant que rien n'est réglé pour ce client.
            tenant_t = db.get(Tenant, t.tenant_id)
            wazuh = wazuh_context.ticket_view(db, t, tenant_t)
            if wazuh:
                out["wazuh"] = wazuh
            # Identifiant Wazuh de l'alerte d'origine et état du lien, montrés dans les détails de l'alerte : sans
            # réglage, l'équipe voit où le lien se règle au lieu de ne rien voir.
            alert_id, _, _ = wazuh_context.origin_alert(db, t)
            out["wazuh_alerte"] = {"id": alert_id, "lien_regle": bool(tenant_t.wazuh_dashboard_url)}
            # Recherches VirusTotal déjà faites sur ce ticket (ADR-0022) : pour l'équipe seulement. La clé est absente
            # pour le client, et absente pour tous quand la fonction est coupée sur l'instance.
            if settings.virustotal_enabled:
                out["virustotal"] = routes_virustotal.ticket_view(db, t)
        audit.record(db, user.username, "ticket.read", "ticket", t.ref, t.tenant_id)
        commit(db)
        return out

    @app.post("/api/v1/tickets/{ref}/qualification")
    def qualify(ref: str, body: QualificationIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        require_open(t)
        sent = body.model_fields_set  # mise à jour partielle : un champ absent n'efface rien
        if "verdict" in sent and body.verdict not in VERDICTS:
            raise HTTPException(422, f"Verdict attendu parmi : {', '.join(VERDICTS)}.")
        if "importance" in sent and body.importance not in IMPORTANCES:
            raise HTTPException(422, f"Importance attendue parmi : {', '.join(IMPORTANCES)}.")
        if "dommages" in sent and body.dommages not in DOMMAGES:
            raise HTTPException(422, f"Dommages attendus parmi : {', '.join(DOMMAGES)}.")
        if "tlp" in sent and body.tlp not in TLP:
            raise HTTPException(422, f"Marquage attendu parmi : {', '.join(TLP)}.")
        tenant = db.get(Tenant, t.tenant_id)
        if "niveau_classification" in sent and body.niveau_classification != t.niveau_classification:
            if body.niveau_classification not in NIVEAUX_CLASSIFICATION:
                raise HTTPException(422, f"Niveau de classification attendu parmi : {', '.join(NIVEAUX_CLASSIFICATION)}.")
            if (NIVEAUX_CLASSIFICATION.index(body.niveau_classification) < NIVEAUX_CLASSIFICATION.index(t.niveau_classification)
                    and user.role != "manager"):
                raise HTTPException(422, "Seul un manager abaisse le niveau de classification d'un incident.")
            t.niveau_classification = body.niveau_classification
        sous_plancher = None
        if "tlp" in sent and body.tlp != t.tlp and tlp_rang(body.tlp) < tlp_rang(tenant.tlp_plancher):
            # TLP plancher du client (ADR-0033) : l'analyste peut monter, pas descendre en dessous ; le manager le peut
            # sur ce ticket, avec un motif tracé.
            if user.role != "manager":
                raise HTTPException(422, f"Le TLP de ce client ne descend pas sous {tenant.tlp_plancher} (politique fixée "
                                         "par le manager).")
            motif = (body.motif_tlp or "").strip()
            if len(motif) < MIN_REASON:
                raise HTTPException(422, f"Passer sous le TLP plancher du client ({tenant.tlp_plancher}) demande un motif "
                                         f"d'au moins {MIN_REASON} caractères.")
            sous_plancher = {"de": t.tlp, "vers": body.tlp, "plancher": tenant.tlp_plancher, "motif": motif}
        if "verdict" in sent and body.verdict != t.verdict and t.status not in ("nouveau", "en_evaluation"):
            raise HTTPException(409, "Le verdict ne peut changer qu'en phase d'évaluation.")
        for f in ("verdict", "importance", "dommages", "impact", "risque", "tlp"):
            if f in sent:
                setattr(t, f, getattr(body, f))
        if t.dommages:  # toujours recalculée sur l'état complet
            t.gravite = gravite(t.dommages, t.importance, tenant.severity_grid)
        t.rex_required = bool(t.verdict and t.verdict != "faux_positif"
                              and is_rex_required(t.gravite or t.criticite_initiale))
        t.qualified_at = t.updated_at = utcnow()
        details = {"verdict": t.verdict, "gravite": t.gravite, "dommages": t.dommages, "importance": t.importance,
                   "tlp": t.tlp, "niveau_classification": t.niveau_classification}
        if body.from_proposal and "dommages" in sent:
            details["source"] = "proposition"
        event(db, t, user, "qualification", details)
        if sous_plancher:
            event(db, t, user, "tlp_sous_plancher", sous_plancher)
        commit(db)
        out = {"ref": t.ref, "verdict": t.verdict, "gravite": t.gravite, "rex_required": t.rex_required}
        if "verdict" in sent:
            # Seuil de faux positifs (ADR-0040, lot 4) : dans une seconde transaction, verrou du client d'abord (même
            # ordre que l'ingestion). Un échec ici n'annule pas la qualification, déjà enregistrée.
            try:
                out["reglages_ouverts"] = [r.ref for r in reglages.examiner_seuil(db, t.tenant_id, [t.rule_id])]
                commit(db)
            except Exception:
                db.rollback()
                log.exception("Seuil de faux positifs après qualification de %s", out["ref"])
        return out

    @app.post("/api/v1/tickets/{ref}/status")
    def change_status(ref: str, body: StatusIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        try:
            check_transition(t.status, body.status, t.verdict, t.rex_required, t.rex_html)
        except TransitionError as exc:
            raise HTTPException(409, str(exc))
        reason = (body.reason or "").strip()
        if body.status == "faux_positif" and len(reason) < MIN_REASON:
            raise HTTPException(422, f"Un motif d'au moins {MIN_REASON} caractères est obligatoire pour clore en faux positif.")
        # Réouverture d'un ticket clos (ADR-0027, décision 6) : réservée à l'équipe, motif obligatoire.
        reouverture = est_reouverture(t.status, body.status)
        if reouverture and len(reason) < MIN_REASON:
            raise HTTPException(422, f"Un motif d'au moins {MIN_REASON} caractères est obligatoire pour rouvrir un ticket clos.")
        old, t.status = t.status, body.status
        t.updated_at = utcnow()
        demandee, ancien_verdict = False, None
        if reouverture:
            t.closed_at = None
            # Requalification obligatoire : sans cela un ticket rouvert se reclorait sur son ancien verdict, sans
            # réexamen. La gravité, les dommages et la synthèse sont gardés ; l'ancien verdict reste au registre interne.
            ancien_verdict, t.verdict, t.qualified_at = t.verdict, None, None
            demandee = t.demande_client == "reouverture"
            if demandee:
                t.demande_client = None          # demande de réouverture du client acceptée (PDIS IV.2.3.l)
            inbox.prevenir_clients(db, t, "reponse_soc", actor=user.display_name)
        if body.status in ("faux_positif", "cloture"):
            t.closed_at = t.updated_at
            inbox.prevenir_clients(db, t, "incident_resolu", actor=None)
            if t.demande_client == "cloture":
                t.demande_client = None          # demande de clôture du client acceptée (PDIS IV.2.3.l)
        # Le client voit le changement de statut, jamais le motif : il est consigné à part, en interne.
        event(db, t, user, "statut", {"from": old, "to": body.status, **({"reouverture": True} if reouverture else {})},
              visible_client=True)
        if body.status == "faux_positif":
            event(db, t, user, "motif_faux_positif", {"motif": reason})
        if reouverture:
            event(db, t, user, "motif_reouverture", {"motif": reason, "demande_du_client": demandee,
                                                     "ancien_verdict": ancien_verdict})
        commit(db)
        return {"ref": t.ref, "status": t.status, "rex_required": t.rex_required}

    def assign_ticket(db: DbSession, user: User, t: Ticket, target: User | None) -> None:
        t.assignee_id = target.id if target else None
        t.updated_at = utcnow()
        event(db, t, user, "affectation", {"assignee": target.username if target else None})
        if target is not None and target.id != user.id:
            inbox.prevenir(db, target, t, "assignation", actor=user.username)

    @app.post("/api/v1/tickets/{ref}/assign")
    def assign(ref: str, body: AssignIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        require_open(t)
        target = None
        if body.username:
            target = db.scalars(select(User).where(User.username == body.username)).first()
            if (target is None or not target.active or target.role not in ("analyst", "manager")
                    or t.tenant_id not in [x.id for x in target.tenants]):
                raise HTTPException(422, "Utilisateur inconnu ou non affecté à ce client.")
        assign_ticket(db, user, t, target)
        commit(db)
        return {"ref": t.ref, "assignee": target.display_name if target else None,
                "assignee_username": target.username if target else None}

    @app.post("/api/v1/tickets/{ref}/prise-en-charge")
    def take(ref: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """« Je prends » (ADR-0032) : s'affecter le ticket ; première action humaine, il est acquitté."""
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        require_open(t)
        if t.assignee_id != user.id:
            avant = db.get(User, t.assignee_id).username if t.assignee_id else None
            t.assignee_id, t.updated_at = user.id, utcnow()
            event(db, t, user, "prise_en_charge", {"assignee": user.username, "avant": avant})
            commit(db)
        return {"ref": t.ref, "assignee": user.display_name, "assignee_username": user.username,
                "acquitted_at": rfc3339(t.acquitted_at)}

    @app.get("/api/v1/tickets/{ref}/assignables")
    def assignables(ref: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        tenant = db.get(Tenant, t.tenant_id)
        users = db.scalars(select(User).where(User.role.in_(("analyst", "manager")), User.active.is_(True))).all()
        return {"items": [{"username": u.username, "display_name": u.display_name}
                          for u in users if tenant in u.tenants]}

    def reveal_embedded_images(db: DbSession, t: Ticket, user: User, html: str, origine: str) -> None:
        """Images insérées depuis l'éditeur : déposées sans visibilité client, elles ne deviennent visibles qu'ici, quand
        un contenu montré au client (commentaire visible, description) les référence. La visibilité est donc décidée par
        le serveur à l'enregistrement du contenu, jamais par l'état d'une case au moment du dépôt. Un client ne peut pas
        rendre visible une pièce interne en citant son adresse ; une pièce d'un autre ticket n'est jamais concernée."""
        if user.role not in ("analyst", "manager"):
            return
        ids = set(EMBEDDED_ATTACHMENT.findall(html or ""))
        if not ids:
            return
        rows = db.scalars(select(Attachment).where(
            Attachment.id.in_(ids), Attachment.ticket_id == t.id, Attachment.kind == "image",
            Attachment.visible_client.is_(False), Attachment.scan_status.not_in(att.ISOLES))).all()
        for a in rows:
            a.visible_client = True
            db.add(CustodyEvent(attachment_id=a.id, actor=user.username, action="visible_client", reason=origine))
            event(db, t, user, "piece_jointe_visible", {"id": a.id, "sha256": a.sha256, "origine": origine},
                  visible_client=True)

    def notify_comment(db: DbSession, t: Ticket, author: User, html: str, visible: bool) -> None:
        """Mentions @identifiant (agents du SOC affectés au client) et réponse d'un client à l'équipe."""
        plain = re.sub(r"<[^>]+>", " ", html)
        names = {m.lower() for m in re.findall(r"(?<![\w.@-])@([A-Za-z0-9][A-Za-z0-9._-]{2,63})", plain)}
        if names:
            for u in db.scalars(select(User).where(func.lower(User.username).in_(names), User.active.is_(True),
                                                   User.role.in_(inbox.ROLES_EQUIPE))).all():
                if u.id != author.id:
                    inbox.prevenir(db, u, t, "mention", actor=author.username)
        if author.role == "client":
            # L'assigné s'il peut lire la réponse, sinon l'équipe du client (keryx/inbox.py, qui_prevenir).
            inbox.prevenir_equipe(db, t, "reponse_client", actor=author.username)
        elif visible:
            inbox.prevenir_clients(db, t, "reponse_soc", actor=author.display_name)   # réponse du SOC au client

    @app.post("/api/v1/tickets/{ref}/comments", status_code=201)
    def add_comment(ref: str, body: CommentIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        t = load_ticket(db, user, ref)
        require_open(t)  # ticket clos : plus d'échanges (rouvrir ou ouvrir un nouveau ticket)
        visible = True if user.role == "client" else body.visible_client
        clean = clean_html(body.body_html)
        if not clean.strip():
            raise HTTPException(422, "Commentaire vide.")
        saisie(db, user, "commentaire", t, {"body_html": clean})
        db.add(Comment(ticket_id=t.id, author_id=user.id, body_html=clean, visible_client=visible))
        audit.record(db, user.username, "ticket.comment", "ticket", t.ref, t.tenant_id, {"visible_client": visible})
        if visible:  # un commentaire interne ne rend jamais visibles les images qu'il contient
            reveal_embedded_images(db, t, user, clean, "commentaire visible par le client")
        notify_comment(db, t, user, clean, visible)
        commit(db)
        return {"ref": t.ref, "visible_client": visible, "body_html": clean}

    @app.put("/api/v1/tickets/{ref}/body")
    def set_body(ref: str, body: BodyIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        require_open(t)
        previous = t.body_html
        t.body_html = clean_html(body.body_html)
        t.updated_at = utcnow()
        # Historique : la version précédente est conservée dans le registre des actions.
        # Taille bornée : au-delà de 20 000 caractères, l'empreinte et la longueur de la version complète
        # restent tracées (le registre d'audit et la base ne grossissent pas de 200 ko à chaque modification).
        kept = previous if len(previous or "") <= MAX_VERSION_CHARS else (previous or "")[:MAX_VERSION_CHARS]
        event(db, t, user, "description", {
            "version_precedente": kept,
            "version_precedente_sha256": hashlib.sha256((previous or "").encode("utf-8")).hexdigest(),
            "version_precedente_longueur": len(previous or ""),
            "tronquee": len(previous or "") > MAX_VERSION_CHARS,
        })
        reveal_embedded_images(db, t, user, t.body_html, "description du ticket")  # la description est lue par le client
        commit(db)
        return {"ref": t.ref, "body_html": t.body_html}

    @app.put("/api/v1/tickets/{ref}/synthese")
    def set_synthese(ref: str, body: SyntheseIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Synthèse évolutive de l'incident et retour d'expérience [PRIS VI.5.3.e, ISO 27002 5.27]."""
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        if t.status in ("faux_positif", "retour_experience"):
            raise HTTPException(409, "Ticket clos : modification impossible.")
        sent = body.model_fields_set
        for f in ("chronologie", "mode_operatoire", "perimetre", "rex_html"):
            if f in sent:
                v = clean_html(getattr(body, f)) if getattr(body, f) else ""
                # Un champ sans texte visible (« <p><br></p> », espaces) est vide : il ne doit pas faire sortir le ticket
                # des dossiers incomplets (ADR-0025). Une image seule reste un contenu.
                setattr(t, f, v if (_visible_text(v) or "<img" in v) else None)
        if "compromission_initiale" in sent:
            t.compromission_initiale = input_date(body.compromission_initiale, "Date de compromission initiale")
        t.updated_at = utcnow()
        event(db, t, user, "synthese", {"champs": sorted(sent)})
        commit(db)
        return {"ref": t.ref, "status": "ok"}

    @app.post("/api/v1/tickets/{ref}/mitre")
    def set_mitre(ref: str, body: MitreIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        require_open(t)
        bad = [x for x in body.techniques if not valid_technique(x)]
        if bad:
            raise HTTPException(422, f"Identifiants MITRE invalides : {', '.join(bad[:5])}")
        if db.scalar(select(func.count()).select_from(MitreTechnique)):  # référentiel importé : on s'y fie
            known_ids = set(db.scalars(select(MitreTechnique.technique_id).where(MitreTechnique.technique_id.in_(body.techniques))))
            unknown = [x for x in dict.fromkeys(body.techniques) if x not in known_ids]
            if unknown:
                raise HTTPException(422, f"Technique inconnue du référentiel ATT&CK importé : {', '.join(unknown[:5])}")
        before = [m["id"] for m in t.mitre]
        known = {m["id"]: m for m in t.mitre}  # on garde nom et tactiques déjà connus
        ref = {r.technique_id: r for r in db.scalars(select(MitreTechnique).where(MitreTechnique.technique_id.in_(body.techniques)))}
        t.mitre = [known.get(x) or {"id": x, "technique": ref[x].name if x in ref else "",
                                    "tactics": ref[x].tactics if x in ref else []}
                   for x in dict.fromkeys(body.techniques)]
        t.mitre_source = "manuel"
        t.updated_at = utcnow()
        event(db, t, user, "mitre_manuel", {"avant": before, "apres": [m["id"] for m in t.mitre]})
        commit(db)
        return {"ref": t.ref, "mitre": [m["id"] for m in t.mitre], "mitre_source": "manuel"}

    @app.get("/api/v1/tickets/{ref}/iodef")
    def export_iodef(ref: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Export IODEF v2 en JSON (RFC 7970, liaison JSON RFC 8727), validé en test contre le schéma de la RFC 8727
        (annexe B). Statut et gravité traduits dans le vocabulaire IODEF ; les valeurs de Keryx suivent en données
        additionnelles."""
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        tenant = db.get(Tenant, t.tenant_id)
        # Machine visée : adresse si elle est connue, nom de l'agent (DomainData) sinon en plus ; rien si ni l'un ni l'autre.
        node: dict[str, Any] = {}
        if t.agent_ip:
            try:
                ip = ipaddress.ip_address(t.agent_ip)
                node["Address"] = [{"value": str(ip), "category": "ipv6-addr" if ip.version == 6 else "ipv4-addr"}]
            except ValueError:
                pass
        if t.agent_name:
            node["DomainData"] = [{"Name": t.agent_name, "system-status": "unknown", "domain-status": "unknown"}]
        severite = t.gravite or t.criticite_initiale
        impact: dict[str, Any] = {"type": "unknown", **IODEF_SEVERITE_MAP.get(severite, {"severity": "unknown"})}
        if t.impact:
            impact["Description"] = [t.impact]
        incident: dict[str, Any] = {
            "purpose": "reporting", "status": IODEF_STATUT_MAP.get(t.status, "in-progress"),
            "IncidentID": {"id": t.ref, "name": "keryx"},
            "GenerationTime": rfc3339(utcnow()), "DetectTime": rfc3339(t.detected_at),
            "ReportTime": rfc3339(t.created_at),
            "Description": [t.title],
            "Assessment": [{"occurrence": "actual", "Impact": [{"BusinessImpact": impact}]}],
            "Contact": [{"role": "creator", "type": "organization", "ContactName": ["Keryx"]},
                        {"role": "cc", "type": "organization", "ContactName": [tenant.name]}],
            "AdditionalData": [{"dtype": "string", "meaning": "tlp", "value": t.tlp},
                               {"dtype": "string", "meaning": "statut-keryx", "value": t.status},
                               *([{"dtype": "string", "meaning": "gravite-keryx", "value": severite}] if severite else [])],
        }
        if t.mitre:
            # Pas de ReferenceName : son « specIndex » renvoie au registre IANA des formats d'information de sécurité, où
            # MITRE ATT&CK ne figure pas. La technique est donnée par son adresse et son identifiant.
            incident["Method"] = [{"Reference": [{"URL": [f"https://attack.mitre.org/techniques/{m['id'].replace('.', '/')}/"],
                                                  "Description": [f"MITRE ATT&CK {m['id']}"]}]} for m in t.mitre]
        if node:
            incident["EventData"] = [{"System": [{"category": "target", "Node": node}]}]
        doc = {"version": "2.0", "lang": "fr", "Incident": [incident]}
        problems = iodef_validate(doc)
        if problems:  # ne jamais émettre un document non conforme
            log.error("Export IODEF non conforme pour %s : %s", t.ref, problems)
            raise HTTPException(500, "Export IODEF non conforme à la structure attendue.")
        audit.record(db, user.username, "ticket.export_iodef", "ticket", t.ref, t.tenant_id)
        commit(db)
        return doc

    # ---------------------------------------------------------------- pièces jointes et preuves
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
        client_ip=client_ip, assign_ticket=assign_ticket, ticket_summary=ticket_summary, promote=promote,
        login_ip_limiter=login_ip_limiter, login_user_limiter=login_user_limiter, sso_only=sso_only,
        count_second_factor_failure=count_second_factor_failure, open_session=open_session,
        set_cookie=_set_cookie, load_attachment=load_attachment, SESSION_COOKIE=SESSION_COOKIE, CSRF_COOKIE=CSRF_COOKIE, oidc_providers=oidc_providers,
        limiter=limiter, attachment_view=attachment_view, input_date=input_date, analyser=analyser,
        require_objets_communs=require_objets_communs, sorties=sorties, sortie=sortie)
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
