"""Routes de l'authentification unique OIDC (Keycloak). Voir oidc.py pour les contrôles du jeton.

Le titulaire doit déjà avoir un compte Keryx (créé par l'Admin) : le SSO n'en crée jamais. La première connexion lie
l'identité fédérée (émetteur + « sub ») au compte, à condition que l'adresse courriel vérifiée du jeton soit celle du
compte Keryx (sinon n'importe quel utilisateur du realm portant le même identifiant pourrait prendre le compte).
La double authentification est celle du realm Keycloak (à imposer côté Keycloak, PDIS IV.3.9).
"""
from __future__ import annotations

import secrets
from datetime import timedelta
from urllib.parse import quote

from fastapi import Depends, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from . import audit, security
from .ids import as_utc, utcnow
from .models import OidcFlow, RepereInstance, Session, User
from .oidc import Discovery, OidcError, pkce_pair

FLOW_MINUTES = 10
# Cookie qui lie une connexion SSO en cours au navigateur qui l'a commencée (RFC 9700 §4.7 : sans ce lien, un tiers ferait
# terminer par sa victime une connexion commencée chez lui). SameSite=Lax : il doit revenir avec la redirection du
# fournisseur d'identité, ce qu'un cookie Strict ne ferait pas.
FLOW_COOKIE = "keryx_sso"
FLOW_COOKIE_PATH = "/api/v1/auth/oidc"


def register(app, ctx) -> None:
    get_db, settings, commit = ctx.get_db, ctx.settings, ctx.commit
    providers = ctx.oidc_providers
    discoveries = {name: Discovery(p) for name, p in providers.items()}

    def redirect_uri(name: str) -> str:
        return f"{settings.public_url.rstrip('/')}/api/v1/auth/oidc/{name}/callback"

    def fail(db: DbSession, reason: str, code: str, name: str, ip: str, username: str | None = None) -> RedirectResponse:
        audit.record(db, username or "anonyme", "auth.sso_failed", None, None, None,
                     {"provider": name, "reason": audit._neutralize(str(reason))[:200], "ip": ip})
        commit(db)
        return RedirectResponse(f"/connexion?sso_error={quote(code)}", status_code=303)

    def sso_logout_url(name: str, id_token: str) -> str | None:
        if name not in providers:
            return None
        return discoveries[name].logout_url(id_token, f"{settings.public_url.rstrip('/')}/connexion")

    ctx.sso_logout_url = sso_logout_url

    @app.get("/api/v1/auth/providers")
    def list_providers():
        return {"items": [{"name": p.name, "label": p.label} for p in providers.values()],
                "local_login_enabled": not settings.oidc_enforce}

    @app.get("/api/v1/auth/oidc/{name}/start")
    def start(name: str, request: Request, db: DbSession = Depends(get_db)):
        if name not in providers:
            raise HTTPException(404, "Fournisseur d'identité inconnu.")
        ip = ctx.client_ip(request)
        if not ctx.login_ip_limiter.allow(ip, db):
            raise HTTPException(429, "Trop de tentatives, réessayez plus tard.")
        # En hexadécimal : une valeur base64url comme « 3--KW21… » est prise pour une injection SQL par le pare-feu
        # applicatif du kit (règle 942100, 18 valeurs sur 200 000 mesurées), et la connexion échouait au hasard.
        state, nonce = secrets.token_hex(32), secrets.token_hex(32)
        verifier, challenge = pkce_pair()
        now = utcnow()
        db.execute(delete(OidcFlow).where(OidcFlow.expires_at < now))  # ménage des flux expirés
        binding = secrets.token_hex(32)
        db.add(OidcFlow(state_hash=security.sha256(f"{state}:{binding}"), provider=name, nonce=nonce, code_verifier=verifier,
                        expires_at=now + timedelta(minutes=FLOW_MINUTES)))
        db.commit()
        try:
            url = discoveries[name].authorization_url(redirect_uri(name), state, nonce, challenge)
        except OidcError:
            return RedirectResponse("/connexion?sso_error=indisponible", status_code=303)
        resp = RedirectResponse(url, status_code=303)
        resp.set_cookie(FLOW_COOKIE, binding, max_age=FLOW_MINUTES * 60, httponly=True, secure=settings.cookie_secure,
                        samesite="lax", path=FLOW_COOKIE_PATH)
        return resp

    @app.get("/api/v1/auth/oidc/{name}/callback")
    def callback(name: str, request: Request, code: str | None = None, state: str | None = None,
                 error: str | None = None, db: DbSession = Depends(get_db)):
        if name not in providers:
            raise HTTPException(404, "Fournisseur d'identité inconnu.")
        ip = ctx.client_ip(request)
        if not ctx.login_ip_limiter.allow(ip, db):
            raise HTTPException(429, "Trop de tentatives, réessayez plus tard.")
        if error or not code or not state:
            return fail(db, error or "paramètres manquants", "refuse", name, ip)
        # L'état n'est reconnu qu'avec le cookie du navigateur qui a commencé la connexion.
        binding = request.cookies.get(FLOW_COOKIE) or ""
        flow = db.get(OidcFlow, security.sha256(f"{state}:{binding}")) if binding and len(binding) <= 100 else None
        if flow is not None:
            db.delete(flow)  # usage unique : l'état ne sert qu'une fois, quel que soit le résultat
            db.commit()
        if flow is None or flow.provider != name or as_utc(flow.expires_at) < utcnow():
            return fail(db, "état inconnu ou expiré", "etat", name, ip)
        disc = discoveries[name]
        try:
            id_token = disc.exchange(code, redirect_uri(name), flow.code_verifier)
            claims = disc.verify(id_token, flow.nonce, settings.oidc_required_acr)
        except OidcError as exc:
            return fail(db, str(exc), "jeton", name, ip)
        issuer, sub = providers[name].issuer, claims["sub"]
        user = db.scalars(select(User).where(User.oidc_issuer == issuer, User.oidc_sub == sub)).first()
        if user is None:
            uname = str(claims.get("preferred_username") or "")[:120]
            cand = db.scalars(select(User).where(User.username == uname)).first() if uname else None
            email, verified = str(claims.get("email") or "").lower(), claims.get("email_verified") is True
            if cand is None or cand.oidc_sub is not None:
                return fail(db, "aucun compte Keryx lié à cette identité", "inconnu", name, ip, uname)
            if cand.role not in providers[name].roles:
                # Avant toute liaison : ce fournisseur n'a pas autorité sur les comptes de ce rôle.
                return fail(db, "liaison refusée : rôle non admis pour ce fournisseur", "inconnu", name, ip, uname)
            if not (verified and cand.email and cand.email.lower() == email):
                return fail(db, "liaison refusée : mail vérifié différent ou absent", "liaison", name, ip, uname)
            cand.oidc_issuer, cand.oidc_sub = issuer, sub
            user = cand
            audit.record(db, user.username, "auth.sso_linked", "user", user.id, None, {"provider": name})
        if user.role not in providers[name].roles:
            # Contrôlé à chaque connexion : un compte lié puis changé de rôle ne garde pas l'accès par ce fournisseur.
            return fail(db, "rôle non admis pour ce fournisseur", "inconnu", name, ip, user.username)
        if not user.active:
            return fail(db, "compte inactif", "inconnu", name, ip, user.username)
        if user.locked_until and as_utc(user.locked_until) > utcnow():
            return fail(db, "compte verrouillé", "verrouille", name, ip, user.username)
        # Une connexion SSO réussie remplace toute session en cours de ce navigateur
        old = request.cookies.get(ctx.SESSION_COOKIE)
        resp = RedirectResponse("/", status_code=303)
        if old:
            from .models import Session
            s = db.get(Session, security.sha256(old))
            if s is not None:
                db.delete(s)
        sid = claims.get("sid")
        ctx.open_session(db, user, resp, ip, "sso", sso=(name, id_token, str(sid)[:255] if isinstance(sid, str) else None))
        resp.delete_cookie(FLOW_COOKIE, path=FLOW_COOKIE_PATH)
        return resp

    # Jetons de déconnexion déjà reçus (« jti ») : un rejeu ne ferme pas une session ouverte depuis, quelle que soit
    # l'instance qui le reçoit. Gardés en base, 10 minutes, ce qui couvre la tolérance d'horloge et la durée de vie courte
    # de ces jetons (ADR-0048, section 25).
    backchannel_refus = ctx.limiter("oidc_backchannel_refus", settings.login_ip_limit, 300)

    @app.post("/api/v1/auth/oidc/{name}/backchannel-logout")
    def backchannel_logout(name: str, request: Request, logout_token: str = Form(default="", max_length=8192),
                           db: DbSession = Depends(get_db)):
        """Déconnexion demandée par le fournisseur (OpenID Connect Back-Channel Logout 1.0) : quand une session est
        fermée dans Keycloak, il l'annonce ici, de serveur à serveur ; les sessions Keryx ouvertes par cette session du
        fournisseur (« sid ») ou, à défaut, pour cette identité (« sub ») sont fermées."""
        no_store = {"Cache-Control": "no-store"}
        if name not in providers:
            return JSONResponse({"error": "invalid_request"}, status_code=400, headers=no_store)
        ip = ctx.client_ip(request)
        # Seuls les jetons refusés sont comptés (30 en 5 minutes par adresse) : un jeton valide est signé par le
        # fournisseur, qui annonce toutes ses déconnexions depuis une seule adresse et ne réessaie pas.
        if backchannel_refus.atteint(ip, db):
            return JSONResponse({"error": "invalid_request"}, status_code=429, headers=no_store)
        try:
            claims = discoveries[name].verify_logout(logout_token)
        except OidcError as exc:
            backchannel_refus.noter(ip, db)
            audit.record(db, "anonyme", "auth.sso_backchannel_refused", None, None, None,
                         {"provider": name, "reason": audit._neutralize(str(exc))[:200], "ip": ip})
            commit(db)
            return JSONResponse({"error": "invalid_request"}, status_code=400, headers=no_store)
        db.execute(delete(RepereInstance).where(RepereInstance.usage == "oidc_jti",
                                                RepereInstance.created_at < utcnow() - timedelta(minutes=10)))
        # Validé avec la fermeture des sessions, ou pas du tout : un échec laisse le jeton utilisable.
        db.add(RepereInstance(usage="oidc_jti", cle=security.sha256(f"{name}\n{claims['jti']}")))
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            return JSONResponse({}, status_code=200, headers=no_store)   # déjà traité : réponse identique, rien de plus
        sid, sub = claims.get("sid"), claims.get("sub")
        q = select(Session).where(Session.sso_provider == name)
        if isinstance(sid, str) and sid:
            q = q.where(Session.sso_sid == sid[:255])
        if isinstance(sub, str) and sub:
            q = q.join(User, User.id == Session.user_id).where(User.oidc_issuer == providers[name].issuer,
                                                                User.oidc_sub == sub)
        rows = db.scalars(q).all()
        users = {s.user_id for s in rows}
        for s in rows:
            db.delete(s)
        for uid in users:
            u = db.get(User, uid)
            audit.record(db, u.username if u else "inconnu", "auth.sso_backchannel_logout", "user", uid, None,
                         {"provider": name, "sessions": sum(1 for s in rows if s.user_id == uid)})
        if not rows:
            audit.record(db, "anonyme", "auth.sso_backchannel_logout", None, None, None, {"provider": name, "sessions": 0})
        commit(db)
        return JSONResponse({}, status_code=200, headers=no_store)

    @app.post("/api/v1/admin/users/{username}/unlink-sso", dependencies=[Depends(ctx.admin_guard)])
    def unlink(username: str, user: User = Depends(ctx.current_user), db: DbSession = Depends(get_db)):
        ctx.require_role(user, "admin")
        u = db.scalars(select(User).where(User.username == username[:120])).first()
        if u is None:
            raise HTTPException(404, "Utilisateur introuvable.")
        u.oidc_issuer = u.oidc_sub = None
        # Les sessions ouvertes par ce lien sont fermées : délier une identité compromise coupe l'accès tout de suite.
        fermees = db.execute(delete(Session).where(Session.user_id == u.id, Session.sso_provider.is_not(None))
                             .execution_options(synchronize_session=False)).rowcount
        audit.record(db, user.username, "user.sso_unlinked", "user", u.id, None, {"sessions_fermees": fermees})
        commit(db)
        return {"status": "ok"}
