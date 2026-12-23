"""Authentification locale : mot de passe, enrôlement et code TOTP, déconnexion, profil de la session.

Sessions par cookie HttpOnly/Secure/SameSite et jeton CSRF en double soumission [RFC 6265, ASVS V3/V7] ; la session
« mot de passe » n'ouvre aucun droit, elle est élevée en session complète après le second facteur (rotation du jeton).
Les clés de sécurité (keryx/routes_webauthn.py) et l'authentification unique (keryx/routes_oidc.py) ouvrent leur session
par les fonctions définies ici.
"""
from __future__ import annotations

import hmac
import logging
from datetime import timedelta

from fastapi import Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session as DbSession

from . import audit, modes, projection, security
from .ids import as_utc, utcnow
from .models import Session, WebAuthnCredential, User

log = logging.getLogger("keryx")

GENERIC_LOGIN_ERROR = "Identifiant ou mot de passe incorrect, ou compte temporairement verrouillé."
SSO_ONLY_ERROR = "La connexion par mot de passe est désactivée : utilisez l'authentification unique (SSO)."


def _no_control_chars(v: str) -> str:
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError("caractères de contrôle interdits")
    return v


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


def register(app, ctx) -> None:
    settings, box, get_db, current_user, commit = ctx.settings, ctx.box, ctx.get_db, ctx.current_user, ctx.commit
    client_ip, sso_only, couvre_tous_les_clients = ctx.client_ip, ctx.sso_only, ctx.couvre_tous_les_clients
    login_ip_limiter, login_user_limiter = ctx.login_ip_limiter, ctx.login_user_limiter
    login_echecs, login_echecs_total = ctx.login_echecs, ctx.login_echecs_total
    _session_from_cookie, _set_cookie = ctx.session_from_cookie, ctx.set_cookie
    SESSION_COOKIE, CSRF_COOKIE = ctx.SESSION_COOKIE, ctx.CSRF_COOKIE

    def _lock(user: User) -> None:
        user.locked_until = utcnow() + timedelta(minutes=settings.lockout_minutes)
        user.failed_attempts = 0

    def essais_epuises(identifiant: str, ip: str, db: DbSession) -> bool:
        """Limite des mots de passe faux pour un identifiant [ASVS 5.0.0 6.3.1, 6.1.1], décidée avant toute
        vérification, donc sans rien dire du mot de passe présenté.

        Seuls les échecs sont comptés, par couple (identifiant, adresse) : `KERYX_LOGIN_USER_LIMIT` en 5 minutes.
        Un inconnu qui épuise ses essais ne ferme donc pas la porte au titulaire, qui vient d'une autre adresse.
        Les échecs de toutes les adresses sont aussi comptés par identifiant, avec un plafond dix fois plus haut :
        une fois atteint (essais répartis sur beaucoup d'adresses), une adresse est refusée dès son premier échec
        dans la fenêtre. Une adresse sans échec garde toujours un essai : le titulaire entre avec le bon mot de
        passe, et la devinette répartie tombe à un essai par adresse et par fenêtre."""
        echecs = login_echecs.compte(f"{identifiant}|{ip}", db)
        return echecs >= login_echecs.limit or (echecs > 0 and login_echecs_total.atteint(identifiant, db))

    @app.post("/api/v1/auth/login")
    def login(body: LoginIn, request: Request, response: Response, db: DbSession = Depends(get_db)):
        ip = client_ip(request)
        identifiant = body.username.lower()
        if not login_ip_limiter.allow(ip, db) or essais_epuises(identifiant, ip, db):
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
            # la limitation par identifiant et par IP freine la force brute. Seul cet échec est compté.
            login_echecs.noter(f"{identifiant}|{ip}", db)
            login_echecs_total.noter(identifiant, db)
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
        jeton, compte = s.token_hash, user.id
        if not login_ip_limiter.allow(ip, db) or not login_user_limiter.allow(user.username.lower(), db):
            raise HTTPException(429, "Trop de tentatives, réessayez plus tard.")
        # Verrou sur la ligne du compte jusqu'à la fin de la requête : les essais simultanés d'un même compte passent
        # un par un. Chacun relit le verrouillage, l'anti-rejeu TOTP, les codes de secours restants et sa session
        # intermédiaire, que l'essai précédent a pu changer ou fermer. [ASVS 5.0.0 6.3.1, 15.4]
        user = db.scalars(select(User).where(User.id == compte).with_for_update(of=User)
                          .execution_options(populate_existing=True)).first()
        s = db.scalars(select(Session).where(Session.token_hash == jeton, Session.stage == "password")
                       .execution_options(populate_existing=True)).first()
        if user is None or not user.active or s is None:
            raise HTTPException(401, "Étape mot de passe requise.")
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

    # Ouverture de session et échec du second facteur : repris par les clés de sécurité et le SSO.
    ctx.promote, ctx.open_session, ctx.count_second_factor_failure = promote, open_session, count_second_factor_failure
