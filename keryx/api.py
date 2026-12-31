"""API REST de Keryx (FastAPI) : construction de l'application et socle commun à toutes les routes.

`create_app` est le point d'entrée (uvicorn, ligne de commande, tests, kit Docker). Il contrôle les réglages, ouvre
la base, pose les gestionnaires d'erreurs et les intergiciels, définit les dépendances communes (session de base,
session de l'utilisateur, contrôle de rôle, accès à un ticket ou à une pièce dans le périmètre du compte) et inscrit
les modules de routes, dans un ordre figé par tests/data/openapi-reference.json. Les routes elles-mêmes sont dans
keryx/routes_*.py et keryx/pris.py (carte des modules : docs/architecture.md ; découpage : ADR-0041).

Erreurs au format Problem Details [RFC 9457]. Sessions par cookie HttpOnly/Secure/SameSite
+ jeton CSRF en double soumission [RFC 6265, ASVS V3/V7]. En-têtes de sécurité
[RFC 6797 HSTS, RFC 9111 Cache-Control: no-store, CSP]. Limitation de débit [RFC 6585 : 429].
"""
from __future__ import annotations

import dataclasses
import logging
import re
import contextlib
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any

from anyio import to_thread
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.orm import Session as DbSession

from . import analyse_llm, audit, export_audit, instances, modes, portee, pret, security, synchro, synchro_portail, taches, timestamping
from . import (
    pris, routes_a_attribuer, routes_admin, routes_astreinte, routes_auth, routes_contexte, routes_ingestion, routes_interface, routes_isi, routes_llm,
    routes_oidc, routes_ops, routes_parc, routes_pdf, routes_pieces, routes_politique, routes_portails, routes_regles,
    routes_reports, routes_suivi_client, routes_tickets, routes_timestamp, routes_traitement, routes_virustotal,
    routes_wazuh, routes_webauthn, routes_work,
)
# Réexporté : des tests remplacent l'analyse antivirus par keryx.api.att (le dépôt des pièces est dans routes_pieces).
from . import attachments as att  # noqa: F401
from .oidc import load_providers
from .bodylimit import BodyLimitMiddleware
from .config import Settings, mode_taches
from .debit import DbRateLimiter, RateLimiter
from .db import Base, make_engine, make_session_factory, verrouiller_ligne
from . import __version__
from .ids import as_utc, bounded_input_date, utcnow
from .models import TLP, Attachment, Session, Tenant, Ticket, TicketEvent, User, tlp_initial, tlp_rang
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
ACQUITTEMENT = frozenset({"prise_en_charge", "affectation", "statut", "qualification", "motif_faux_positif"})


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
    try:
        engine = make_engine(settings.database_url, settings=settings, application=True)
    except ValueError as exc:               # réglage KERYX_DB_* hors bornes
        raise RuntimeError(str(exc)) from None
    if settings.auto_create_schema:
        Base.metadata.create_all(engine)  # tests uniquement ; sinon `alembic upgrade head`
    SessionLocal = make_session_factory(engine)
    if engine.dialect.name == "postgresql":
        # Un rôle superutilisateur ou BYPASSRLS contourne la Row-Level Security sans aucune erreur : le dire au
        # démarrage, clairement. Le démarrage continue (installation existante) ; « keryx roles-base --etat » le relève.
        from sqlalchemy.exc import SQLAlchemyError

        from . import roles_pg
        try:
            with engine.connect() as connexion:
                attributs = roles_pg.contournement(connexion)
        except SQLAlchemyError:
            attributs = []          # base injoignable : signalée par ailleurs, ce contrôle ne change pas le démarrage
        if attributs:
            log.error("CLOISONNEMENT AFFAIBLI : %s.", roles_pg.message_contournement(attributs))
    oidc_providers = load_providers(settings.oidc_providers, settings.oidc_allow_http)
    shared = (settings.rate_limit_backend or ("db" if settings.database_url.startswith("postgresql") else "memory")) == "db"
    if not shared and settings.api_processus > 1:
        # Constat A11 : chaque processus compterait de son côté, la limite serait multipliée d'autant.
        raise RuntimeError("Plusieurs processus (WEB_CONCURRENCY) : les limites de débit se comptent en base. Retirer "
                           "KERYX_RATE_LIMIT_BACKEND=memory, et employer PostgreSQL.")

    def limiter(name: str, limit: int, window_s: int):
        return DbRateLimiter(SessionLocal, name, limit, window_s) if shared else RateLimiter(limit, window_s)

    login_ip_limiter = limiter("login_ip", settings.login_ip_limit, 300)
    login_user_limiter = limiter("login_user", settings.login_user_limit, 300)
    # Mots de passe faux, comptés à part (keryx/routes_auth.py) : par couple (identifiant, adresse), et en tout par
    # identifiant avec un plafond dix fois plus haut. Un inconnu ne peut pas fermer la porte au titulaire.
    login_echecs = limiter("login_echec", settings.login_user_limit, 300)
    login_echecs_total = limiter("login_echec_total", settings.login_user_limit * 10, 300)

    # Pas d'interface Swagger : elle charge ses scripts depuis un CDN (aucun service externe).
    @contextlib.asynccontextmanager
    async def cycle_de_vie(application: FastAPI):
        # Démarrage et arrêt propre des tâches de fond (ADR-0043). Mode « api » : ce processus les exécute. Mode
        # « worker » : aucune ici, `keryx worker` les porte. À l'arrêt (SIGTERM reçu par le serveur) : plus aucun
        # passage ne commence, les passages en cours se terminent dans un délai borné et rendent leur bail.
        to_thread.current_default_thread_limiter().total_tokens = settings.api_fils
        # Registre des instances (ADR-0048, section 27) : lève si la clé maîtresse n'est pas celle de la base.
        presence = instances.Presence(SessionLocal, settings, "api")
        await run_in_threadpool(presence.demarrer)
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
            await run_in_threadpool(presence.arreter)

    app = FastAPI(title="Keryx", version=__version__, docs_url=None, redoc_url=None, openapi_url="/api/openapi.json",
                  lifespan=cycle_de_vie)
    app.state.settings = settings
    app.state.engine = engine
    app.state.SessionLocal = SessionLocal
    app.state.box = box

    # -- erreurs
    @app.exception_handler(HTTPException)
    async def _http_exc(_req: Request, exc: HTTPException):
        reponse = problem(exc.status_code, _title(exc.status_code), str(exc.detail) if exc.detail else None)
        if exc.status_code == 429:      # les fenêtres de débit durent une minute au moins [RFC 6585 §4, RFC 9110 §10.2.3]
            reponse.headers["Retry-After"] = (exc.headers or {}).get("Retry-After", "60")
        elif exc.headers and "Retry-After" in exc.headers:
            reponse.headers["Retry-After"] = exc.headers["Retry-After"]
        return reponse

    @app.exception_handler(RequestValidationError)
    async def _val_exc(_req: Request, exc: RequestValidationError):
        return problem(422, "Requête invalide", "; ".join(str(e.get("msg", "")) for e in exc.errors())[:500])

    @app.exception_handler(OperationalError)
    @app.exception_handler(PoolTimeoutError)
    async def _base_indisponible(_req: Request, exc: Exception):
        # Base injoignable, en cours de redémarrage ou de bascule, pool épuisé, requête annulée par le serveur : la
        # panne est passagère et n'est pas un défaut de Keryx. 503 avec Retry-After (RFC 9110 §15.6.4), sans détail :
        # le message du pilote peut nommer l'hôte ou le rôle (ADR-0048, constat A2).
        log.error("Base de données indisponible (%s)", type(getattr(exc, "orig", None) or exc).__name__)
        reponse = problem(503, "Service indisponible", "La base de données ne répond pas. Réessayer dans un instant.")
        reponse.headers["Retry-After"] = "5"
        return reponse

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
        # Caractère nul dans l'adresse ou la recherche : aucun usage, et PostgreSQL le refuse (erreur 500 sinon).
        if b"%00" in request.scope.get("query_string", b"") or "\x00" in request.scope["path"]:
            response = problem(422, "Requête invalide", "L'adresse contient un caractère nul.")
        else:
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
            raise HTTPException(401, "Authentification requise (password + code TOTP).")
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            if not x_csrf_token or not security.hmac_equal(x_csrf_token, s.csrf_token):
                raise HTTPException(403, "Token CSRF manquant ou invalide.")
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
    # `keryx worker` (ADR-0043). Voir la construction de l'exécuteur, après l'inscription des routes.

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

    export_limiter = limiter("export", settings.export_user_limit, 60)

    def compter_export(user: User = Depends(current_user), db: DbSession = Depends(get_db)) -> None:
        """PDF, CSV et archives : chacun relit et met en page des données ; un compte ne peut pas en demander sans fin."""
        if not export_limiter.allow(user.id, db):
            raise HTTPException(429, "Trop d'exports en peu de temps : réessayer dans une minute.", headers={"Retry-After": "60"})

    # ---------------------------------------------------------------- contexte partagé par les modules de routes
    # Chaque module reçoit ce contexte dans register(app, ctx) et y prend ses dépendances : aucun module de routes
    # n'importe keryx.api (pas d'import circulaire). Un module qui définit une fonction reprise par d'autres la dépose
    # ici : routes_auth (promote, open_session, count_second_factor_failure), routes_tickets (ticket_summary),
    # routes_traitement (assign_ticket), routes_pieces (attachment_view, analyser, quota_pieces), routes_oidc (sso_logout_url).
    ctx = SimpleNamespace(
        settings=settings, box=box, SessionLocal=SessionLocal, oidc_providers=oidc_providers,
        get_db=get_db, current_user=current_user, commit=commit, session_from_cookie=_session_from_cookie,
        set_cookie=_set_cookie, SESSION_COOKIE=SESSION_COOKIE, CSRF_COOKIE=CSRF_COOKIE, client_ip=client_ip,
        sso_only=sso_only, limiter=limiter, login_ip_limiter=login_ip_limiter, login_user_limiter=login_user_limiter,
        login_echecs=login_echecs, login_echecs_total=login_echecs_total,
        require_role=require_role, admin_guard=admin_guard, require_objets_communs=require_objets_communs,
        couvre_tous_les_clients=couvre_tous_les_clients, visible_tenant_ids=visible_tenant_ids,
        load_ticket=load_ticket, verrouiller_ticket=verrouiller_ticket, load_attachment=load_attachment,
        require_open=require_open, compter_export=compter_export, event=event, saisie=saisie, input_date=input_date, sensibilite=sensibilite,
        sorties=sorties, sortie=sortie)

    # ---------------------------------------------------------------- routes
    # L'ordre d'inscription est l'ordre de résolution des routes : il est figé, avec la description OpenAPI, par
    # tests/data/openapi-reference.json (scripts/reference_openapi.py). Toute route se déclare aussi dans
    # tests/cloisonnement_declarations.py.
    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    # Disponibilité (ADR-0048, constat A3) : /healthz dit que le processus vit, /readyz qu'il peut servir (base
    # joignable, schéma au niveau attendu). Publique, réduite à un état ; la cause va au journal du serveur.
    sonde_base = pret.SondeBase(engine, schema=not settings.auto_create_schema)
    app.state.sonde_base = sonde_base

    @app.get("/readyz", responses={503: {"description": "La base ne répond pas, ou son schéma n'est pas au niveau "
                                                         "attendu par cette version."}})
    async def readyz():
        prete = await sonde_base.prete()
        return JSONResponse({"status": "ok" if prete else "indisponible"}, status_code=200 if prete else 503,
                            headers={"Cache-Control": "no-store"})

    routes_auth.register(app, ctx)
    routes_ingestion.register(app, ctx)
    routes_tickets.register(app, ctx)
    routes_traitement.register(app, ctx)
    routes_pieces.register(app, ctx)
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
    routes_contexte.register(app, ctx)
    routes_regles.register(app, ctx)
    routes_astreinte.register(app, ctx)
    routes_a_attribuer.register(app, ctx)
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

    routes_interface.register(app, ctx)     # en dernier : sa route attrape tout chemin restant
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
