"""Administration dans l'interface : comptes, clients, clés d'API, table MITRE, profil, état du système.

[PDIS IV.3.4.b revue des comptes ; IV.3.9.d à h séparation administrateur / opérateur ;
PRIS IV.3.n, o ; ISO/IEC 27002 5.15, 5.16, 5.17, 5.18, 8.2] Toutes ces routes sont réservées au rôle Admin
(sauf la table MITRE, ouverte aussi au Manager, et le profil, ouvert à chacun pour son propre compte).
Un Admin ne lit jamais le contenu des tickets : aucune route d'ici n'y donne accès.
"""
from __future__ import annotations

import os
import shutil
import socket
from datetime import timedelta
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session as DbSession
from sqlalchemy.orm import object_session

from . import analyse_llm, audit, boite_envoi, controle_audit, export_audit, inbox, instances, limites, notify, portee, projection, security
from . import serveurs
from . import taches
from . import wazuh_agents as wa
from . import wazuh_findings, wazuh_rattrapage
from . import wazuh_context as wz
from .config import mode_taches
from .db import ecart_horloge_ms, serialize_writes
from .ids import as_utc, rfc3339, utcnow
from .mitre import valid_technique
from .models import (NOM_SERVICE_LLM, ROLE_SERVICE_LLM, ROLES, ApiKey, Attachment, AuditEntry, MitreMapping, Notification, ServeurPartage, Session,
                     Tenant, Ticket, User, WebAuthnCredential)

SILENT_KEY_HOURS = 24


class UserCreateIn(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9._-]{3,64}$")
    display_name: str = Field(min_length=1, max_length=200)
    role: str
    email: str | None = Field(default=None, max_length=254)
    clients: list[str] = Field(default_factory=list, max_length=100)
    password: str = Field(min_length=12, max_length=256)


class UserPatchIn(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=200)
    role: str | None = None
    email: str | None = Field(default=None, max_length=254)
    clients: list[str] | None = Field(default=None, max_length=100)
    active: bool | None = None


class PasswordResetIn(BaseModel):
    password: str = Field(min_length=12, max_length=256)


class ClientCreateIn(BaseModel):
    key: str = Field(pattern=r"^[A-Za-z0-9]{1,16}$")
    name: str = Field(min_length=1, max_length=200)


class ClientPatchIn(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    contact_emails: list[str] | None = Field(default=None, max_length=50)
    contacts_criticite: dict[str, str] | None = None     # adresse -> criticité minimale (PDIS IV.2.3.d)
    severity_grid: dict | None = None
    retention_months: int | None = Field(default=None, ge=6, le=120)  # PDIS IV.2.2.w : 6 mois minimum
    conserver_contexte: bool | None = None                          # PDIS IV.5.3.6 : toute la prestation
    sla: dict | None = None
    max_attachment_mb: int | None = Field(default=None, ge=1, le=20)
    pieces_max_mo: int | None = Field(default=None, ge=1, le=10_000_000)          # volume des pièces ; null : valeur de l'instance
    ingestion_limite: int | None = Field(default=None, ge=limites.LIMITE_MIN)     # alertes par minute ; null : valeur de l'instance
    # Contexte Wazuh (ADR-0021). Champ absent = inchangé ; null ou vide = effacé. Les identifiants ne sont jamais relus.
    wazuh_dashboard_url: str | None = Field(default=None, max_length=500)
    wazuh_recherche_url: str | None = Field(default=None, max_length=500)
    wazuh_indexer_url: str | None = Field(default=None, max_length=300)
    wazuh_index_pattern: str | None = Field(default=None, max_length=128)
    wazuh_indexer_source: str | None = Field(default=None, max_length=128)
    wazuh_indexer_user: str | None = Field(default=None, max_length=128)
    wazuh_indexer_password: str | None = Field(default=None, max_length=256)
    wazuh_tls_verify: bool | None = None
    wazuh_ca_pem: str | None = Field(default=None, max_length=20000)
    # Parc d'agents (ADR-0030) : API du manager Wazuh, même confiance TLS que l'indexeur.
    wazuh_api_url: str | None = Field(default=None, max_length=300)
    wazuh_api_user: str | None = Field(default=None, max_length=128)
    wazuh_api_password: str | None = Field(default=None, max_length=256)
    wazuh_api_group: str | None = Field(default=None, max_length=128)
    # Envoi des règles par Keryx (ADR-0040, lot 8) : compte d'écriture distinct, accord écrit du client obligatoire.
    wazuh_regles_user: str | None = Field(default=None, max_length=128)
    wazuh_regles_password: str | None = Field(default=None, max_length=256)
    wazuh_regles_accord: str | None = Field(default=None, max_length=300)
    # Réception des alertes de Wazuh 5 : Keryx lit les findings dans l'indexeur du client (ADR-0047).
    wazuh5_ingestion: bool | None = None
    # Rattrapage des alertes de Wazuh 4.x dans l'indexeur du client (ADR-0049) : actif par défaut, l'Admin peut le couper.
    rattrapage_wazuh4: bool | None = None


WAZUH_FIELDS = ("wazuh_dashboard_url", "wazuh_recherche_url", "wazuh_indexer_url", "wazuh_index_pattern", "wazuh_indexer_source", "wazuh_indexer_user",
                "wazuh_indexer_password", "wazuh_tls_verify", "wazuh_ca_pem",
                "wazuh_api_url", "wazuh_api_user", "wazuh_api_password", "wazuh_api_group",
                "wazuh_regles_user", "wazuh_regles_password", "wazuh_regles_accord")


class ApiKeyCreateIn(BaseModel):
    client: str | None = Field(default=None, max_length=16)
    serveur: str | None = Field(default=None, max_length=300)     # adresse de l'API Wazuh d'un serveur partagé (ADR-0056)
    name: str = Field(min_length=1, max_length=120)


class MitreIn(BaseModel):
    technique: str = Field(max_length=16)
    name: str = Field(default="", max_length=200)
    tactic: str = Field(default="", max_length=120)
    rule_id: str | None = Field(default=None, max_length=64)       # 36 caractères pour une règle Wazuh 5 (ADR-0047)
    rule_group: str | None = Field(default=None, max_length=120)


class ChangePasswordIn(BaseModel):
    current: str = Field(max_length=256)
    new: str = Field(min_length=12, max_length=256)


class RegenCodesIn(BaseModel):
    password: str = Field(max_length=256)


def _grid_ok(grid: dict) -> bool:
    from .severity import DOMMAGES, IMPORTANCES
    from .models import SEVERITIES
    return all(isinstance(grid.get(d), dict) and all(grid[d].get(i) in SEVERITIES for i in IMPORTANCES)
               for d in DOMMAGES)


def _sla_ok(sla: dict) -> bool:
    from .models import SEVERITIES
    for sev, v in sla.items():
        if sev not in SEVERITIES or not isinstance(v, dict):
            return False
        for k, h in v.items():
            if k not in ("qualification", "resolution") or not isinstance(h, (int, float)) or not 0 < h <= 24 * 365:
                return False
    return True


def register(app, ctx) -> None:
    get_db, current_user, require_role, commit = ctx.get_db, ctx.current_user, ctx.require_role, ctx.commit
    settings, box = ctx.settings, ctx.box
    admin_guard = ctx.admin_guard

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

    def tenants_by_keys(db: DbSession, keys: list[str]) -> list[Tenant]:
        out = []
        for k in dict.fromkeys(x.strip().upper() for x in keys):
            t = db.scalars(select(Tenant).where(Tenant.key == k)).first()
            if t is None:
                raise HTTPException(422, f"Client inconnu : {k}")
            out.append(t)
        return out

    def check_role_clients(role: str, tenants: list[Tenant]) -> None:
        if role not in ROLES:
            raise HTTPException(422, f"Rôle attendu parmi : {', '.join(ROLES)}.")
        if role == "client" and len(tenants) != 1:
            raise HTTPException(422, "Un compte Client est rattaché à exactement un client.")
        if role == "admin" and tenants:
            raise HTTPException(422, "Un compte Admin n'est rattaché à aucun client (séparation admin / opérateurs).")
        if role in ("analyst", "manager") and not tenants:
            raise HTTPException(422, "Affecter au moins un client à cet utilisateur.")

    def nature(role: str) -> str:
        """Analyste et manager ont la même cloche et peuvent être assignés ; client et Admin non."""
        return "equipe" if role in inbox.ROLES_EQUIPE else role

    def user_view(u: User) -> dict:
        return {"username": u.username, "display_name": u.display_name, "role": u.role, "email": u.email,
                "active": u.active, "enrolled": u.enrolled, "sso": bool(u.oidc_sub), "clients": [t.key for t in u.tenants],
                "last_login_at": rfc3339(u.last_login_at), "recovery_codes_left": len(u.recovery_codes or []),
                "locked": bool(u.locked_until and as_utc(u.locked_until) > utcnow()),
                "compte_de_service": compte_de_service(u)}

    def compte_de_service(u: User) -> bool:
        return u.role == ROLE_SERVICE_LLM or u.username.lower() == NOM_SERVICE_LLM

    def refuser_compte_de_service(db: DbSession, acteur: User, u: User, operation: str) -> None:
        """Le compte auteur des analyses automatiques (ADR-0039) n'a ni mot de passe, ni second facteur, ni session, et
        n'écrit que des commentaires internes. Lui donner un rôle, un secret ou un client ferait signer de son nom des
        écrits d'une personne : aucune route d'administration ne le modifie. Le refus est tracé."""
        if compte_de_service(u):
            audit.record(db, acteur.username, "user.compte_de_service_refuse", "user", u.id, None, {"operation": operation})
            commit(db)
            raise HTTPException(409, "Compte de service de l'analyse automatique : il ne peut être ni modifié, ni "
                                     "désactivé, ni doté d'un password ou d'un second facteur. Pour arrêter "
                                     "l'analyse automatique, régler KERYX_LLM_ACTIF=false.")

    def drop_webauthn(db: DbSession, u: User) -> None:
        db.execute(delete(WebAuthnCredential).where(WebAuthnCredential.user_id == u.id))

    def require_enrollment(u: User) -> None:
        """Le titulaire enrôle lui-même son application TOTP à sa prochaine connexion : l'Admin ne voit jamais
        ce secret (séparation administrateur / opérateur, PDIS IV.3.9.d à h)."""
        u.totp_secret, u.recovery_codes, u.last_totp_step, u.enrolled = "", [], None, False

    def client_de_console(u: User) -> bool:
        """Compte client d'une console (ADR-0037) : aucun secret dans la console, il s'active sur son portail."""
        return settings.mode == "console" and u.role == "client"

    def issue_enroll_code(db: DbSession, u: User) -> dict:
        """Génère le code d'activation. Envoyé directement au titulaire par courriel quand le SMTP et son adresse
        existent (l'Admin ne le voit alors jamais) ; sinon rendu une fois à l'Admin, qui le transmet hors bande.
        Compte client d'une console : nouvelle génération d'activation, le portail efface les secrets qu'il détient ;
        le code sert aussi de mot de passe temporaire sur le portail."""
        code = security.new_activation_code()
        u.enroll_code_hash = security.sha256(code)
        u.enroll_code_expires = utcnow() + timedelta(hours=72)
        adresse = settings.public_url
        if client_de_console(u):
            require_enrollment(u)
            u.password_hash = projection.INUTILISABLE
            u.activation_gen = (u.activation_gen or 0) + 1
            from . import synchro
            synchro.compte_reactive(db, u)
            p = next((x for x in (notify.portail_du_client(db, settings, t) for t in u.tenants) if x), None)
            adresse = p.adresse if p else adresse
        # Mode worker (ADR-0043) : l'API n'ouvre pas de connexion vers le relais de messagerie, et le code ne s'écrit
        # pas en clair dans la boîte d'envoi : il est rendu une fois à l'Admin, comme sans relais.
        if settings.smtp_host and u.email and mode_taches(settings) != "worker":
            try:
                notify._send(settings, u.email, "[Keryx] Activation de votre compte",
                             f"Votre code d'activation (valable 72 h) : {code}\n"
                             f"Connexion : {adresse}\n")
                return {"activation": "courriel"}
            except Exception:  # noqa: BLE001 - repli : remise manuelle par l'Admin
                pass
        return {"activation": "administrateur", "enrollment_code": code}

    def drop_sessions(db: DbSession, u: User) -> None:
        db.execute(delete(Session).where(Session.user_id == u.id))

    def get_user(db: DbSession, username: str) -> User:
        u = db.scalars(select(User).where(User.username == username[:120])).first()
        if u is None:
            raise HTTPException(404, "Utilisateur introuvable.")
        return u

    # ---------------------------------------------------------------- comptes
    @app.get("/api/v1/admin/users", dependencies=[Depends(ctx.admin_guard)])
    def users_list(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        users = db.scalars(select(User).order_by(User.role, User.username)).all()
        items = [user_view(u) for u in users]
        if settings.mode == "console":
            # Compte client d'une console (ADR-0037) : il s'active sur son portail ; l'état se lit dans la copie du
            # journal du portail (enrôlement terminé après la dernière activation délivrée).
            # Un compte à réactiver (portail revenu en arrière ou réinitialisé) n'est pas activé, quelle que soit la
            # copie du journal.
            from . import synchro
            from .models import AuditPortail, Portail
            a_reactiver = {x["id"] for p in db.scalars(select(Portail)) for x in synchro.comptes_a_reactiver(db, p)}
            for it, u in zip(items, users, strict=True):
                if u.role == "client":
                    depuis = rfc3339(as_utc(u.enroll_code_expires) - timedelta(hours=72)) if u.enroll_code_expires else ""
                    it["enrolled"] = u.id not in a_reactiver and bool(db.scalars(select(AuditPortail.seq).where(
                        AuditPortail.tenant_id.in_([t.id for t in u.tenants]),
                        AuditPortail.object_id == u.id, AuditPortail.action == "auth.enroll_done",
                        AuditPortail.ts >= depuis).limit(1)).first())
                    it["portail"] = True
        return {"items": items}

    @app.post("/api/v1/admin/users", status_code=201, dependencies=[Depends(ctx.admin_guard)])
    def users_create(body: UserCreateIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        tenants = tenants_by_keys(db, body.clients)
        check_role_clients(body.role, tenants)
        if body.username.lower() == NOM_SERVICE_LLM:
            raise HTTPException(409, "Cet identifiant est réservé au compte de service de l'analyse automatique.")
        if db.scalars(select(User).where(User.username == body.username)).first():
            raise HTTPException(409, "Cet identifiant existe déjà.")
        u = User(username=body.username, display_name=body.display_name, role=body.role, email=body.email,
                 password_hash=security.hash_password(body.password), totp_secret="", recovery_codes=[],
                 enrolled=False, tenants=tenants)
        db.add(u)
        db.flush()
        grant = issue_enroll_code(db, u)
        audit.record(db, user.username, "user.create", "user", u.id, None,
                     {"role": body.role, "clients": [t.key for t in tenants], "activation": grant["activation"]})
        commit(db)
        return {**user_view(u), **grant}  # mot de passe temporaire : le titulaire le change à sa première connexion

    @app.patch("/api/v1/admin/users/{username}", dependencies=[Depends(ctx.admin_guard)])
    def users_patch(username: str, body: UserPatchIn, user: User = Depends(current_user),
                    db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        u = get_user(db, username)
        refuser_compte_de_service(db, user, u, "modification")
        sent = body.model_fields_set
        # Le courriel d'un compte n'est jamais modifiable : c'est la clé de liaison de son identité SSO (la liaison se
        # fait sur le courriel vérifié). Le changer, l'ajouter ou l'effacer permettrait de rattacher le compte à une
        # autre identité. Un courriel identique renvoyé tel quel (formulaire complet) est toléré ; rien n'est appliqué
        # d'une demande refusée.
        if "email" in sent and (body.email or None) != (u.email or None):
            raise HTTPException(422, "Le mail d'un compte n'est pas modifiable : il sert de clé de liaison SSO. "
                                     "Si l'adresse doit changer, créez un nouveau compte et désactivez celui-ci.")
        role = body.role if "role" in sent and body.role else u.role
        tenants = tenants_by_keys(db, body.clients) if "clients" in sent and body.clients is not None else list(u.tenants)
        check_role_clients(role, tenants)
        if u.id == user.id and (role != u.role or body.active is False):
            raise HTTPException(409, "Vous ne pouvez pas modifier votre propre rôle ni vous désactiver.")
        changes = {}
        # Clients retirés au compte, ou compte qui change de nature (équipe, client, Admin) : ses tickets ouverts sont
        # désaffectés et sa cloche vidée de ce qu'il ne peut plus lire. Fait en premier : verrous des tickets avant
        # le journal [PDIS IV.3.8.g ; PRIS IV.3.d ; ISO/IEC 27002:2022 5.18].
        retires = {t.id for t in u.tenants} - {t.id for t in tenants}
        if nature(role) != nature(u.role) or retires:
            # Seule écriture de l'Admin sur des tickets : la désaffectation, sans lecture de leur contenu.
            with portee.systeme(db, "désaffectation des tickets d'un compte retiré d'un client", ecriture=True):
                retrait = inbox.retirer_du_perimetre(db, u, user.username,
                                                     None if nature(role) != nature(u.role) else retires)
            if retrait["tickets"]:
                changes["tickets_desaffectes"] = len(retrait["tickets"])
            if retrait["cloche"]:
                changes["cloche_retiree"] = retrait["cloche"]
        # Nom affiché : tracé [ancien, nouveau].
        if "display_name" in sent and body.display_name and body.display_name != u.display_name:
            changes["display_name"] = [u.display_name, body.display_name]
            u.display_name = body.display_name
        if role != u.role:
            changes["role"] = [u.role, role]
            u.role = role
        if [t.key for t in tenants] != [t.key for t in u.tenants]:
            changes["clients"] = [t.key for t in tenants]
            u.tenants = tenants
        if "active" in sent and body.active is not None and body.active != u.active:
            changes["active"] = body.active
            u.active = body.active
        # Clé VirusTotal (ADR-0022) : réservée à l'analyste et au manager. Un compte qui quitte ces rôles la perd ;
        # l'Admin ne la voit pas, il sait seulement qu'elle a été effacée.
        if u.role not in ("analyst", "manager") and u.vt_api_key:
            u.vt_api_key = None
            changes["cle_virustotal"] = "effacee"
        if changes.get("active") is False or "role" in changes or "clients" in changes:
            drop_sessions(db, u)  # les droits changent : reconnexion obligatoire
        audit.record(db, user.username, "user.update", "user", u.id, None, changes)
        commit(db)
        return user_view(u)

    @app.post("/api/v1/admin/users/{username}/reset-2fa", dependencies=[Depends(ctx.admin_guard)])
    def users_reset_2fa(username: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Réinitialisation de la 2FA, réservée à l'Admin et tracée [plan : exigences fonctionnelles]."""
        require_role(user, "admin")
        u = get_user(db, username)
        refuser_compte_de_service(db, user, u, "reinitialisation_2fa")
        require_enrollment(u)
        drop_webauthn(db, u)  # une réinitialisation de la 2FA retire aussi les clés de sécurité
        u.failed_attempts, u.locked_until = 0, None
        drop_sessions(db, u)
        grant = issue_enroll_code(db, u)
        audit.record(db, user.username, "user.reset_2fa", "user", u.id, None, {"activation": grant["activation"]})
        commit(db)
        return {**user_view(u), **grant}

    @app.post("/api/v1/admin/users/{username}/reset-password", dependencies=[Depends(ctx.admin_guard)])
    def users_reset_password(username: str, body: PasswordResetIn, user: User = Depends(current_user),
                             db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        u = get_user(db, username)
        refuser_compte_de_service(db, user, u, "reinitialisation_mot_de_passe")
        u.password_hash = security.hash_password(body.password)
        u.failed_attempts, u.locked_until = 0, None
        drop_sessions(db, u)
        grant = issue_enroll_code(db, u) if not u.enrolled else {}
        audit.record(db, user.username, "user.reset_password", "user", u.id, None, {"activation": grant["activation"]} if grant else {})
        commit(db)
        return {**user_view(u), **grant}

    # ---------------------------------------------------------------- clients
    def volume_pieces(db: DbSession) -> dict[str, int]:
        """Octets gardés par client : un décompte, sans contenu, hors de la portée de l'Admin."""
        with portee.systeme(db, "volume des pièces par client, pour l'Admin"):
            return dict(db.execute(select(Attachment.tenant_id, func.sum(Attachment.size)).where(
                Attachment.storage_name.is_not(None), Attachment.lifecycle != "detruit").group_by(Attachment.tenant_id)).all())

    def cle_du_conflit(t: Tenant) -> str | None:
        """Client relevé sur le même manager Wazuh sous une autre adresse : nommé à l'Admin seul, qui doit corriger."""
        autre = object_session(t).get(Tenant, t.wazuh_api_conflit) if t.wazuh_api_conflit else None
        return autre.key if autre else None

    def client_view(t: Tenant, tickets: int = 0, pieces: int | None = None) -> dict:
        return {"key": t.key, "name": t.name, "contact_emails": t.contact_emails or [],
                "contacts_criticite": t.contacts_criticite or {},
                "severity_grid": t.severity_grid, "retention_months": t.retention_months,
                "conserver_contexte": bool(t.conserver_contexte), "sla": t.sla,
                "max_attachment_mb": t.max_attachment_mb,
                "pieces_max_mo": t.pieces_max_mo, "pieces_max_mo_defaut": settings.pieces_client_max_mo,
                "pieces_mo": None if pieces is None else round(int(pieces) / 1048576, 1),
                "ingestion_limite": t.ingestion_limite, "ingestion_limite_defaut": settings.ingest_client_limit,
                "ingestion_limite_max": settings.ingest_client_limit_max,
                # Contexte Wazuh : adresses et options visibles de l'Admin ; du compte de lecture, seul un indicateur.
                "wazuh_dashboard_url": t.wazuh_dashboard_url, "wazuh_recherche_url": t.wazuh_recherche_url,
                "wazuh_indexer_url": t.wazuh_indexer_url,
                "wazuh_index_pattern": t.wazuh_index_pattern, "wazuh_indexer_source": t.wazuh_indexer_source,
                "wazuh_tls_verify": t.wazuh_tls_verify,
                "wazuh_ca_pem": t.wazuh_ca_pem,
                "wazuh_credentials_set": bool(t.wazuh_indexer_user and t.wazuh_indexer_password),
                "wazuh_link_enabled": bool(t.wazuh_dashboard_url), "wazuh_context_enabled": wz.context_configured(t),
                # Parc d'agents : adresse, groupe et état du dernier relevé ; du compte, seul un indicateur.
                "wazuh_api_url": t.wazuh_api_url, "wazuh_api_group": t.wazuh_api_group,
                "wazuh_api_credentials_set": bool(t.wazuh_api_user and t.wazuh_api_password),
                # Envoi des règles (ADR-0040, lot 8) : du compte d'écriture, seul un indicateur ; l'accord est une référence.
                "wazuh_regles_credentials_set": bool(t.wazuh_regles_user and t.wazuh_regles_password),
                "wazuh_regles_accord": t.wazuh_regles_accord,
                "wazuh_agents_polled_at": rfc3339(t.wazuh_agents_polled_at), "wazuh_agents_error": t.wazuh_agents_error,
                "wazuh_api_conflit": cle_du_conflit(t),
                # Wazuh 5 (ADR-0047) : version retenue pour ce client et état de la lecture de ses findings.
                "wazuh_version": wz.version_wazuh(t), "wazuh_manager_version": t.wazuh_manager_version,
                "wazuh5": {**wazuh_findings.etat(t), "intervalle_s": settings.wazuh5_poll_s},
                # Rattrapage des alertes de Wazuh 4.x (ADR-0049) : état, dernier passage, alertes rattrapées, erreur.
                "rattrapage": wazuh_rattrapage.etat(t, settings),
                "tickets": tickets, "created_at": rfc3339(t.created_at)}

    def apply_wazuh_api(db: DbSession, t: Tenant, body: ClientPatchIn, sent: set, trust_before: tuple) -> str:
        """Réglages de l'API du manager Wazuh (parc d'agents, ADR-0030), mêmes règles que pour l'indexeur : une
        adresse ou une confiance TLS changée emporte le compte enregistré. Renvoie l'état du compte pour l'audit."""
        credentials = "inchanges"
        new_user = "wazuh_api_user" in sent and bool(body.wazuh_api_user)
        new_password = "wazuh_api_password" in sent and bool(body.wazuh_api_password)
        if (t.wazuh_tls_verify, t.wazuh_ca_pem) != trust_before and (t.wazuh_tls_verify is False or t.wazuh_ca_pem != trust_before[1]) \
                and (t.wazuh_api_user or t.wazuh_api_password) and not (new_user and new_password):
            t.wazuh_api_user = t.wazuh_api_password = None
            credentials = "effaces"
        previous_url, previous_group = t.wazuh_api_url, t.wazuh_api_group
        if ("wazuh_api_url" in sent and (body.wazuh_api_url or "").strip() != (t.wazuh_api_url or "")) \
                or ("wazuh_api_group" in sent and (body.wazuh_api_group or "").strip() != (t.wazuh_api_group or "")):
            serialize_writes(db, wa.VERROU_PARC)      # jamais pendant l'écriture d'un relevé
            db.refresh(t, ["wazuh_api_conflit", "wazuh_api_preuves"])      # un relevé a pu les écrire depuis la lecture de la fiche
        if "wazuh_api_group" in sent:
            t.wazuh_api_group = wa.validate_group(body.wazuh_api_group) if (body.wazuh_api_group or "").strip() else None
        if "wazuh_api_url" in sent:
            t.wazuh_api_url = (wz.parse_indexer_url(body.wazuh_api_url, settings.wazuh_allow_loopback).url
                               if (body.wazuh_api_url or "").strip() else None)
            if t.wazuh_api_url != previous_url and (t.wazuh_api_user or t.wazuh_api_password) and not (new_user and new_password):
                t.wazuh_api_user = t.wazuh_api_password = None
                credentials = "effaces"
        for name, validate in (("wazuh_api_user", wz.validate_username), ("wazuh_api_password", wz.validate_password)):
            if name in sent:
                value = getattr(body, name)
                setattr(t, name, box.encrypt(validate(value), f"{name}:{t.id}") if value else None)
                credentials = "definis" if value else "effaces"
        if bool(t.wazuh_api_user) != bool(t.wazuh_api_password):
            raise wz.ConfigError("Indiquer ensemble l'identifiant et le password du compte de lecture de l'API Wazuh.")
        if t.wazuh_api_user and not t.wazuh_api_url:
            raise wz.ConfigError("Indiquer l'adresse de l'API Wazuh avant le compte de lecture.")
        if t.wazuh_api_url:
            # Manager partagé entre clients : sans groupe propre à chacun, /agents renverrait les agents des autres
            # clients [PDIS IV.3.8.g]. Deux clients sur la même API doivent avoir chacun un groupe, et des groupes différents.
            # Le groupe « default » contient tous les agents enregistrés sans groupe : jamais propre à un client. Un agent
            # pouvant porter plusieurs groupes, Keryx écarte en plus, au relevé, ceux qui portent le groupe d'un autre client.
            for other in db.scalars(select(Tenant).where(Tenant.id != t.id, Tenant.wazuh_api_url == t.wazuh_api_url)):
                if not t.wazuh_api_group or not other.wazuh_api_group or other.wazuh_api_group == t.wazuh_api_group \
                        or "default" in (t.wazuh_api_group, other.wazuh_api_group):
                    raise wz.ConfigError(f"Le client {other.key} utilise déjà cette API Wazuh : donner à chaque client un "
                                         "groupe Wazuh qui ne contient que ses propres agents (pas « default »), différent pour chacun.")
        if t.wazuh_api_url != previous_url:
            # Autre manager (ou plus aucun) : les numéros d'agent ne désignent plus les mêmes machines. L'état courant est
            # effacé ; l'historique reste, rattaché à son manager d'origine, et n'est plus mêlé au nouveau.
            with portee.systeme(db, "API Wazuh du client changée : état du parc effacé", ecriture=True):
                wa.effacer_parc(db, t.id)
            # Conflit de manager (ADR-0056) : levé pour ce client, et pour l'autre si l'adresse est maintenant la même. Sinon
            # l'autre reste arrêté : les agents de celui-ci sont peut-être encore sur son manager (routes_parc.conflit_connu).
            if t.wazuh_api_url:
                for autre in db.scalars(select(Tenant).where(Tenant.wazuh_api_conflit == t.id, Tenant.wazuh_api_url == t.wazuh_api_url)
                                        .execution_options(populate_existing=True)).all():
                    autre.wazuh_api_conflit = autre.wazuh_agents_error = None
            t.wazuh_api_conflit = t.wazuh_api_preuves = None
            t.wazuh_manager_version = t.wazuh_agents_polled_at = None
            t.wazuh_events_ok = False
            serveurs.rattacher(db, t.wazuh_api_url)
        if t.wazuh_api_url != previous_url or t.wazuh_api_group != previous_group:
            t.wazuh_agents_error = None
        return credentials

    def apply_wazuh_regles(t: Tenant, body: ClientPatchIn, sent: set, trust_before: tuple, url_avant: str | None) -> str:
        """Compte d'écriture des règles (ADR-0040, lot 8). Mêmes règles que le compte de lecture : une adresse d'API ou une
        confiance TLS changée l'emporte ; il exige l'adresse de l'API et la référence de l'accord écrit du client, dont
        le retrait l'emporte aussi."""
        state = "inchanges"
        nouveaux = "wazuh_regles_user" in sent and bool(body.wazuh_regles_user) and "wazuh_regles_password" in sent \
            and bool(body.wazuh_regles_password)
        confiance = (t.wazuh_tls_verify, t.wazuh_ca_pem) != trust_before and (t.wazuh_tls_verify is False or t.wazuh_ca_pem != trust_before[1])
        if (t.wazuh_regles_user or t.wazuh_regles_password) and not nouveaux and (confiance or t.wazuh_api_url != url_avant):
            t.wazuh_regles_user = t.wazuh_regles_password = None
            state = "effaces"
        if "wazuh_regles_accord" in sent:
            t.wazuh_regles_accord = wz.clean_text(body.wazuh_regles_accord, 300) or None
        for name, validate in (("wazuh_regles_user", wz.validate_username), ("wazuh_regles_password", wz.validate_password)):
            if name in sent:
                value = getattr(body, name)
                setattr(t, name, box.encrypt(validate(value), f"{name}:{t.id}") if value else None)
                state = "definis" if value else "effaces"
        if not t.wazuh_regles_accord and (t.wazuh_regles_user or t.wazuh_regles_password):
            if "wazuh_regles_accord" in sent and not nouveaux:
                t.wazuh_regles_user = t.wazuh_regles_password = None      # accord retiré : le compte n'est plus utilisable
                state = "effaces"
            else:
                raise wz.ConfigError("Indiquer la référence de l'accord écrit du client avant le compte d'écriture des rules.")
        if bool(t.wazuh_regles_user) != bool(t.wazuh_regles_password):
            raise wz.ConfigError("Indiquer ensemble l'identifiant et le password du compte d'écriture des rules.")
        if t.wazuh_regles_user and not t.wazuh_api_url:
            raise wz.ConfigError("Indiquer l'adresse de l'API Wazuh avant le compte d'écriture des rules.")
        return state

    def apply_wazuh(db: DbSession, t: Tenant, body: ClientPatchIn, sent: set) -> dict:
        """Applique les réglages du contexte Wazuh (ADR-0021) et renvoie ce qui en est tracé dans l'audit : des noms
        d'hôte et des indicateurs, jamais un identifiant ni un mot de passe. Lève ConfigError (422) sans rien enregistrer."""
        if "wazuh_dashboard_url" in sent:
            t.wazuh_dashboard_url = wz.validate_dashboard_template(body.wazuh_dashboard_url) if (body.wazuh_dashboard_url or "").strip() else None
        if "wazuh_recherche_url" in sent:
            t.wazuh_recherche_url = wz.validate_dashboard_template(body.wazuh_recherche_url, wz.SEARCH_VARIABLES) if (body.wazuh_recherche_url or "").strip() else None
        if "wazuh_index_pattern" in sent:
            t.wazuh_index_pattern = wz.validate_index_pattern(body.wazuh_index_pattern) if (body.wazuh_index_pattern or "").strip() else None
        if "wazuh_indexer_source" in sent:
            t.wazuh_indexer_source = wz.validate_source(body.wazuh_indexer_source) if (body.wazuh_indexer_source or "").strip() else None
        trust_before = (t.wazuh_tls_verify, t.wazuh_ca_pem)
        if "wazuh_tls_verify" in sent:
            t.wazuh_tls_verify = True if body.wazuh_tls_verify is None else body.wazuh_tls_verify
        if "wazuh_ca_pem" in sent:
            t.wazuh_ca_pem = wz.normalize_ca_pem(body.wazuh_ca_pem) if (body.wazuh_ca_pem or "").strip() else None
        credentials = "inchanges"
        new_user = "wazuh_indexer_user" in sent and bool(body.wazuh_indexer_user)
        new_password = "wazuh_indexer_password" in sent and bool(body.wazuh_indexer_password)
        # Contrôle TLS retiré ou autorité changée : le serveur qui recevra le compte n'est plus celui qui était
        # authentifié à la saisie. Comme pour un changement d'adresse, le compte enregistré doit être ressaisi.
        if (t.wazuh_tls_verify, t.wazuh_ca_pem) != trust_before and (t.wazuh_tls_verify is False or t.wazuh_ca_pem != trust_before[1]) \
                and (t.wazuh_indexer_user or t.wazuh_indexer_password) and not (new_user and new_password):
            t.wazuh_indexer_user = t.wazuh_indexer_password = None
            credentials = "effaces"
        url_api_avant = t.wazuh_api_url
        api_credentials = apply_wazuh_api(db, t, body, sent, trust_before)
        regles_credentials = apply_wazuh_regles(t, body, sent, trust_before, url_api_avant)
        if "wazuh_indexer_url" in sent:
            previous = t.wazuh_indexer_url
            if (body.wazuh_indexer_url or "").strip():
                t.wazuh_indexer_url = wz.parse_indexer_url(body.wazuh_indexer_url, settings.wazuh_allow_loopback).url
            else:
                t.wazuh_indexer_url = None
            # Une adresse retirée ou changée emporte le compte enregistré : sinon, il suffirait de modifier l'adresse
            # pour faire envoyer ce compte à un autre serveur. Il doit être ressaisi avec la nouvelle adresse.
            if t.wazuh_indexer_url != previous and (t.wazuh_indexer_user or t.wazuh_indexer_password) \
                    and not (new_user and new_password):
                t.wazuh_indexer_user = t.wazuh_indexer_password = None
                credentials = "effaces"
            # En Wazuh 5, le compte d'écriture des règles est présenté à l'indexeur (API Content Manager, ADR-0040,
            # complément du 23/12/2026) : il suit la même règle que le compte de lecture.
            if t.wazuh_indexer_url != previous and (t.wazuh_regles_user or t.wazuh_regles_password) \
                    and regles_credentials != "definis":
                t.wazuh_regles_user = t.wazuh_regles_password = None
                regles_credentials = "effaces"
        for name, validate in (("wazuh_indexer_user", wz.validate_username), ("wazuh_indexer_password", wz.validate_password)):
            if name in sent:
                value = getattr(body, name)
                # Contexte de chiffrement propre au client et au champ : un secret recopié ailleurs ne se déchiffre pas.
                setattr(t, name, box.encrypt(validate(value), f"{name}:{t.id}") if value else None)
                credentials = "definis" if value else "effaces"
        if bool(t.wazuh_indexer_user) != bool(t.wazuh_indexer_password):
            raise wz.ConfigError("Indiquer ensemble l'identifiant et le password du compte de lecture de l'indexer.")
        if t.wazuh_indexer_user and not t.wazuh_indexer_url:
            raise wz.ConfigError("Indiquer l'adresse de l'indexer avant le compte de lecture.")
        if t.wazuh_indexer_url:
            # Indexeur partagé : les numéros d'agent ne sont uniques que par manager Wazuh. Deux clients sur le même
            # indexeur avec des motifs d'index qui peuvent se recouvrir liraient les événements l'un de l'autre : chacun
            # doit alors avoir sa source Wazuh (manager ou cluster), différente [PDIS IV.3.8.g ; ADR-0031].
            other = wz.source_conflict(db, t, strict=False)
            if other is not None:
                raise wz.ConfigError(f"Le client {other.key} lit un indexer Wazuh avec un motif d'index qui peut recouvrir "
                                     "celui-ci : donner à chaque client sa source Wazuh, du même type (manager ou cluster) "
                                     "et de nom différent, ou des motifs d'index distincts.")
        dashboard = urlsplit(t.wazuh_dashboard_url).hostname if t.wazuh_dashboard_url else None
        return {"tableau_de_bord": dashboard, "api": wz.parse_indexer_url(t.wazuh_api_url, True).label if t.wazuh_api_url else None,
                "groupe_api": t.wazuh_api_group, "identifiants_api": api_credentials,
                "identifiants_regles": regles_credentials, "accord_regles": t.wazuh_regles_accord,
                "indexeur": wz.parse_indexer_url(t.wazuh_indexer_url, True).label if t.wazuh_indexer_url else None,
                "motif_index": t.wazuh_index_pattern, "source_indexeur": t.wazuh_indexer_source,
                "verification_tls": t.wazuh_tls_verify,
                "autorite_propre": bool(t.wazuh_ca_pem), "identifiants": credentials}

    @app.get("/api/v1/admin/clients", dependencies=[Depends(ctx.admin_guard)])
    def clients_list(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        # L'Admin ne lit aucun ticket : seul leur nombre par client est compté, hors de sa portée.
        with portee.systeme(db, "nombre de tickets par client, pour l'Admin"):
            counts = dict(db.execute(select(Ticket.tenant_id, func.count()).group_by(Ticket.tenant_id)).all())
        volumes = volume_pieces(db)
        return {"items": [client_view(t, counts.get(t.id, 0), volumes.get(t.id, 0)) for t in db.scalars(select(Tenant).order_by(Tenant.key))]}

    @app.post("/api/v1/admin/clients", status_code=201, dependencies=[Depends(ctx.admin_guard)])
    def clients_create(body: ClientCreateIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        key = body.key.upper()
        if db.scalars(select(Tenant).where(Tenant.key == key)).first():
            raise HTTPException(409, "Ce client existe déjà.")
        t = Tenant(key=key, name=body.name)
        db.add(t)
        db.flush()
        audit.record(db, user.username, "client.create", "tenant", key, t.id)
        commit(db)
        return client_view(t)

    @app.patch("/api/v1/admin/clients/{key}", dependencies=[Depends(ctx.admin_guard)])
    def clients_patch(key: str, body: ClientPatchIn, user: User = Depends(current_user),
                      db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        t = db.scalars(select(Tenant).where(Tenant.key == key.upper()[:16])).first()
        if t is None:
            raise HTTPException(404, "Client introuvable.")
        sent = body.model_fields_set
        changed = []
        details: dict = {"champs": changed}
        if "name" in sent and body.name:
            t.name = body.name
            changed.append("name")
        if "contact_emails" in sent:
            t.contact_emails = [e.strip() for e in (body.contact_emails or []) if "@" in e and len(e) <= 254]
            changed.append("contact_emails")
        if "contacts_criticite" in sent:
            seuils = {k.strip(): v for k, v in (body.contacts_criticite or {}).items()}
            if any(v not in ("Faible", "Moyenne", "Élevée", "Critique") for v in seuils.values()):
                raise HTTPException(422, "Criticality minimale attendue parmi : Faible, Moyenne, Élevée, Critique.")
            t.contacts_criticite = {k: v for k, v in seuils.items() if k in (t.contact_emails or []) and v != "Faible"} or None
            changed.append("contacts_criticite")
        if "severity_grid" in sent:
            if body.severity_grid is not None and not _grid_ok(body.severity_grid):
                raise HTTPException(422, "Grille invalide : 3 niveaux de dommages × 3 importances, severities connues.")
            t.severity_grid = body.severity_grid
            changed.append("severity_grid")
        if "retention_months" in sent:
            t.retention_months = body.retention_months
            changed.append("retention_months")
        if body.conserver_contexte is not None and body.conserver_contexte != bool(t.conserver_contexte):
            t.conserver_contexte = body.conserver_contexte
            changed.append("conserver_contexte")
        if "max_attachment_mb" in sent:
            t.max_attachment_mb = body.max_attachment_mb
            changed.append("max_attachment_mb")
        if "pieces_max_mo" in sent and body.pieces_max_mo != t.pieces_max_mo:
            details["pieces_max_mo"] = {"avant": t.pieces_max_mo, "apres": body.pieces_max_mo}
            t.pieces_max_mo = body.pieces_max_mo
            changed.append("pieces_max_mo")
        if "ingestion_limite" in sent and body.ingestion_limite != t.ingestion_limite:
            if (body.ingestion_limite or 0) > settings.ingest_client_limit_max:
                raise HTTPException(422, f"Limite d'alertes par minute : {settings.ingest_client_limit_max} au plus sur cette instance.")
            details["ingestion_limite"] = {"avant": t.ingestion_limite, "apres": body.ingestion_limite}
            t.ingestion_limite = body.ingestion_limite
            changed.append("ingestion_limite")
        if "sla" in sent:
            if body.sla is not None and not _sla_ok(body.sla):
                raise HTTPException(422, "Délais invalides : par severity, qualification et resolution en heures.")
            t.sla = body.sla
            changed.append("sla")
        if sent & set(WAZUH_FIELDS):
            try:
                details["wazuh"] = apply_wazuh(db, t, body, sent)
            except wz.ConfigError as exc:
                raise HTTPException(422, str(exc))
            changed.extend(f for f in WAZUH_FIELDS if f in sent)
        if body.wazuh5_ingestion is not None and body.wazuh5_ingestion != bool(t.wazuh5_ingestion):
            if body.wazuh5_ingestion:
                # Mêmes refus que la lecture elle-même : compte de lecture, source distincte sur un indexeur partagé,
                # source qui borne en Wazuh 5 [PDIS IV.3.8.g]. La lecture commence à l'activation : les findings
                # antérieurs ne deviennent pas des tickets.
                t.wazuh5_ingestion = True
                db.flush()
                try:
                    wazuh_findings.configuration(db, settings, box, t)
                except wazuh_findings.Refus as exc:
                    raise HTTPException(422, exc.message)
                t.wazuh5_curseur, t.wazuh5_reprise, t.wazuh5_erreur, t.wazuh5_lu_at = utcnow(), None, None, None
            else:
                t.wazuh5_ingestion, t.wazuh5_reprise, t.wazuh5_erreur = False, None, None
            changed.append("wazuh5_ingestion")
            details["wazuh5_ingestion"] = bool(t.wazuh5_ingestion)
        elif t.wazuh5_ingestion and sent & set(WAZUH_FIELDS):
            # Réglage de l'indexeur changé pendant que la lecture est active : il doit rester lisible et borné.
            db.flush()
            try:
                wazuh_findings.configuration(db, settings, box, t)
            except wazuh_findings.Refus as exc:
                raise HTTPException(422, f"{exc.message} Couper d'abord la lecture des alertes de Wazuh 5 de ce client.")
        if body.rattrapage_wazuh4 is not None and body.rattrapage_wazuh4 != bool(t.rattrapage_actif):
            # Coupure ou reprise du rattrapage Wazuh 4 (ADR-0049), tracée à part [PDIS IV.3.9.c]. Coupé, une alerte
            # perdue par la chaîne d'envoi n'est plus relue dans l'indexeur.
            wazuh_rattrapage.activer(db, t, body.rattrapage_wazuh4, user.username)
            changed.append("rattrapage_wazuh4")
            details["rattrapage_wazuh4"] = bool(t.rattrapage_actif)
        db.flush()      # ligne du client avant le verrou du journal : ordre commun (db.verrouiller_ligne)
        audit.record(db, user.username, "client.update", "tenant", t.key, t.id, details)
        commit(db)
        return client_view(t)

    # ---------------------------------------------------------------- clés d'API
    def key_view(k: ApiKey | ServeurPartage, tenant: Tenant | None) -> dict:
        last = as_utc(k.last_used_at or k.created_at)  # clé neuve : le délai court depuis sa création
        silent = (not k.revoked) and (last is None or last < utcnow() - timedelta(hours=SILENT_KEY_HOURS))
        return {"id": k.id, "client": tenant.key if tenant else None, "name": k.name, "prefix": k.prefix, "revoked": k.revoked,
                "created_at": rfc3339(k.created_at), "last_used_at": rfc3339(k.last_used_at), "silent": silent}

    def serveur_view(db: DbSession, s: ServeurPartage) -> dict:
        """Clé d'un serveur partagé (ADR-0056) : même forme qu'une clé de client, plus ses clients et le nombre de managers
        qui peuvent attribuer ses alertes sans client reconnu."""
        clients = serveurs.concernes(db, s)
        ids = {t.id for t in clients}
        managers = db.scalars(select(User).where(User.role == "manager", User.active.is_(True))).all()
        return {**key_view(s, None), "serveur": s.api_url, "clients": [t.key for t in clients],
                "managers": sum(1 for u in managers if ids and ids <= {t.id for t in u.tenants})}

    def serveurs_possibles(db: DbSession) -> list[dict]:
        """Adresses d'API Wazuh communes à plusieurs clients : celles pour lesquelles une clé partagée a un sens."""
        par = {}
        for t in db.scalars(select(Tenant).where(Tenant.wazuh_api_url.is_not(None)).order_by(Tenant.key)):
            par.setdefault(t.wazuh_api_url, []).append(t.key)
        # `retires` : clients connus d'une clé de cette adresse et plus reliés. Une clé neuve les oublie : à l'Admin de
        # vérifier qu'aucun de leurs agents n'est resté sur le manager.
        connus = {}
        for s in db.scalars(select(ServeurPartage)):
            connus.setdefault(s.api_url, set()).update(t.key for t in serveurs.concernes(db, s))
        return [{"serveur": u, "clients": c, "retires": sorted(connus.get(u, set()) - set(c))}
                for u, c in sorted(par.items()) if len(c) > 1]

    @app.get("/api/v1/admin/api-keys", dependencies=[Depends(ctx.admin_guard)])
    def keys_list(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        rows = db.execute(select(ApiKey, Tenant).join(Tenant, Tenant.id == ApiKey.tenant_id)
                          .order_by(Tenant.key, ApiKey.created_at)).all()
        partages = db.scalars(select(ServeurPartage).order_by(ServeurPartage.created_at)).all()
        return {"items": [key_view(k, t) for k, t in rows] + [serveur_view(db, s) for s in partages],
                "serveurs": serveurs_possibles(db), "silent_after_hours": SILENT_KEY_HOURS}

    @app.post("/api/v1/admin/api-keys", status_code=201, dependencies=[Depends(ctx.admin_guard)])
    def keys_create(body: ApiKeyCreateIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        if bool(body.client) == bool(body.serveur):
            raise HTTPException(422, "Indiquer soit un client, soit un serveur Wazuh partagé.")
        plain, prefix, digest = security.new_api_key()
        if body.serveur:
            if body.serveur not in [x["serveur"] for x in serveurs_possibles(db)]:
                raise HTTPException(422, "Aucun serveur Wazuh partagé à cette adresse : régler d'abord l'API Wazuh et le groupe de "
                                         "chacun de ses clients.")
            s = ServeurPartage(name=body.name, api_url=body.serveur, clients="", prefix=prefix, key_hash=digest)
            db.add(s)
            serveurs.retenir(db, s)
            db.flush()
            vue = serveur_view(db, s)
            audit.record(db, user.username, "apikey.create", "serveur", s.name, None, {"prefix": prefix})
            commit(db)
            return {**vue, "key": plain}
        t = db.scalars(select(Tenant).where(Tenant.key == body.client.upper())).first()
        if t is None:
            raise HTTPException(422, "Client inconnu.")
        k = ApiKey(tenant_id=t.id, name=body.name, prefix=prefix, key_hash=digest)
        db.add(k)
        db.flush()
        audit.record(db, user.username, "apikey.create", "tenant", t.key, t.id, {"name": body.name, "prefix": prefix})
        commit(db)
        return {**key_view(k, t), "key": plain}  # clé en clair : affichée une seule fois

    @app.post("/api/v1/admin/api-keys/{key_id}/revoke", dependencies=[Depends(ctx.admin_guard)])
    def keys_revoke(key_id: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        k = db.get(ApiKey, key_id[:36])
        if k is None and (s := db.get(ServeurPartage, key_id[:36])) is not None:
            s.revoked = True
            audit.record(db, user.username, "apikey.revoke", "serveur", s.name, None, {"prefix": s.prefix})
            commit(db)
            return serveur_view(db, s)
        if k is None:
            raise HTTPException(404, "Clé introuvable.")
        k.revoked = True
        t = db.get(Tenant, k.tenant_id)
        audit.record(db, user.username, "apikey.revoke", "tenant", t.key, t.id, {"prefix": k.prefix})
        commit(db)
        return key_view(k, t)

    @app.post("/api/v1/admin/api-keys/{key_id}/rotate", status_code=201, dependencies=[Depends(ctx.admin_guard)])
    def keys_rotate(key_id: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Crée une clé de remplacement et révoque l'ancienne : à déployer sur le manager Wazuh aussitôt."""
        require_role(user, "admin")
        old = db.get(ApiKey, key_id[:36])
        plain, prefix, digest = security.new_api_key()
        if old is None and (s := db.get(ServeurPartage, key_id[:36])) is not None:
            suivant = ServeurPartage(name=s.name, api_url=s.api_url, clients=s.clients, prefix=prefix, key_hash=digest, annonce_at=s.annonce_at)
            db.add(suivant)
            s.revoked = True
            db.flush()
            audit.record(db, user.username, "apikey.rotate", "serveur", s.name, None, {"old": s.prefix, "new": prefix})
            commit(db)
            return {**serveur_view(db, suivant), "key": plain}
        if old is None:
            raise HTTPException(404, "Clé introuvable.")
        t = db.get(Tenant, old.tenant_id)
        new = ApiKey(tenant_id=t.id, name=old.name, prefix=prefix, key_hash=digest)
        db.add(new)
        old.revoked = True
        db.flush()
        audit.record(db, user.username, "apikey.rotate", "tenant", t.key, t.id,
                     {"old": old.prefix, "new": prefix})
        commit(db)
        return {**key_view(new, t), "key": plain}

    # ---------------------------------------------------------------- table MITRE
    @app.get("/api/v1/mitre/mappings")
    def mitre_list(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin", "manager")
        rows = db.scalars(select(MitreMapping).order_by(MitreMapping.technique_id)).all()
        return {"items": [{"id": m.id, "technique": m.technique_id, "name": m.technique_name, "tactic": m.tactic,
                           "rule_id": m.rule_id, "rule_group": m.rule_group, "created_by": m.created_by,
                           "created_at": rfc3339(m.created_at)} for m in rows]}

    @app.post("/api/v1/mitre/mappings", status_code=201)
    def mitre_create(body: MitreIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin", "manager")
        ctx.require_objets_communs(db, user, "Table de correspondance MITRE")
        if not valid_technique(body.technique):
            raise HTTPException(422, "Identifiant MITRE invalide (ex. T1110 ou T1543.003).")
        if bool(body.rule_id) == bool(body.rule_group):
            raise HTTPException(422, "Indiquer soit un identifiant de rule, soit un groupe de rules.")
        m = MitreMapping(rule_id=body.rule_id, rule_group=body.rule_group, technique_id=body.technique,
                         technique_name=body.name, tactic=body.tactic, created_by=user.username)
        db.add(m)
        db.flush()
        audit.record(db, user.username, "mitre.mapping_create", None, body.technique, None,
                     {"rule": body.rule_id, "group": body.rule_group})
        commit(db)
        return {"id": m.id}

    @app.delete("/api/v1/mitre/mappings/{mapping_id}")
    def mitre_delete(mapping_id: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin", "manager")
        ctx.require_objets_communs(db, user, "Table de correspondance MITRE")
        m = db.get(MitreMapping, mapping_id[:36])
        if m is None:
            raise HTTPException(404, "Correspondance introuvable.")
        db.delete(m)
        audit.record(db, user.username, "mitre.mapping_delete", None, m.technique_id, None,
                     {"rule": m.rule_id, "group": m.rule_group})
        commit(db)
        return {"status": "ok"}

    # ---------------------------------------------------------------- profil (chacun, son propre compte)
    # Mots de passe actuels faux présentés depuis une session ouverte : comptés par compte, comme à la connexion
    # (KERYX_LOGIN_USER_LIMIT en 5 minutes). Une session volée ne sert pas à deviner le mot de passe. [ASVS 6.3.1]
    mdp_actuel_echecs = ctx.limiter("mot_de_passe_actuel", settings.login_user_limit, 300)

    def mot_de_passe_actuel(db: DbSession, user: User, propose: str, action_echec: str, message: str) -> None:
        """Vérifie le mot de passe actuel du compte de la session ; lève 429 quand les échecs récents atteignent la
        limite (avant toute vérification), 403 et une entrée d'audit quand il est faux."""
        if mdp_actuel_echecs.atteint(user.id, db):
            raise HTTPException(429, "Trop de tentatives, réessayez plus tard.")
        if not security.verify_password(user.password_hash, propose):
            mdp_actuel_echecs.noter(user.id, db)
            audit.record(db, user.username, action_echec, "user", user.id)
            commit(db)
            raise HTTPException(403, message)

    @app.post("/api/v1/me/password")
    def change_password(body: ChangePasswordIn, request: Request, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        mot_de_passe_actuel(db, user, body.current, "auth.password_change_failed", "Password actuel incorrect.")
        user.password_hash = security.hash_password(body.new)
        # Les autres sessions de ce compte sont fermées (la session courante est conservée).
        current = ctx.session_from_cookie(request, db)
        db.execute(delete(Session).where(Session.user_id == user.id,
                                         Session.token_hash != (current.token_hash if current else "")))
        audit.record(db, user.username, "auth.password_changed", "user", user.id)
        commit(db)
        return {"status": "ok"}

    @app.post("/api/v1/me/recovery-codes")
    def regen_codes(body: RegenCodesIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        mot_de_passe_actuel(db, user, body.password, "auth.recovery_codes_failed", "Password incorrect.")
        plain, hashed = security.new_recovery_codes()
        user.recovery_codes = hashed
        audit.record(db, user.username, "auth.recovery_codes_regenerated", "user", user.id)
        commit(db)
        return {"recovery_codes": plain}

    @app.get("/api/v1/me/sessions")
    def my_sessions(request: Request, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Sessions ouvertes du compte ; « courante » marque celle de ce navigateur (A08), pour fermer les autres sans
        se déconnecter soi-même. Ni adresse IP ni navigateur conservés : rien de plus que ce que la session porte déjà."""
        current = ctx.session_from_cookie(request, db)
        rows = db.scalars(select(Session).where(Session.user_id == user.id, Session.stage == "full")
                          .order_by(Session.last_seen_at.desc())).all()
        return {"items": [{"id": s.token_hash[:16], "created_at": rfc3339(s.created_at),
                           "last_seen_at": rfc3339(s.last_seen_at), "expires_at": rfc3339(s.expires_at),
                           "sso": bool(s.sso_provider),
                           "courante": bool(current and current.token_hash == s.token_hash)} for s in rows]}

    @app.delete("/api/v1/me/sessions")
    def revoke_other_sessions(request: Request, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Ferme toutes les sessions du compte sauf celle de ce navigateur (appareil perdu, poste partagé)."""
        current = ctx.session_from_cookie(request, db)
        rows = db.scalars(select(Session).where(Session.user_id == user.id)).all()
        n = 0
        for s in rows:
            if current is None or s.token_hash != current.token_hash:
                db.delete(s)
                n += 1
        audit.record(db, user.username, "auth.sessions_revoked_others", "user", user.id, None, {"sessions": n})
        commit(db)
        return {"status": "ok", "fermees": n}

    @app.delete("/api/v1/me/sessions/{session_id}")
    def revoke_session(session_id: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        rows = db.scalars(select(Session).where(Session.user_id == user.id,
                                                Session.token_hash.like(session_id[:16] + "%"))).all()
        if not rows:
            raise HTTPException(404, "Session introuvable.")
        for s in rows:
            db.delete(s)
        audit.record(db, user.username, "auth.session_revoked", "user", user.id)
        commit(db)
        return {"status": "ok"}

    # ---------------------------------------------------------------- état du système
    def _clamav_state() -> str:
        if not settings.clamav_host:
            return "non configuré"
        try:
            with socket.create_connection((settings.clamav_host, settings.clamav_port), timeout=2) as s:
                s.sendall(b"zPING\0")
                return "disponible" if s.recv(16).startswith(b"PONG") else "réponse inattendue"
        except OSError:
            return "injoignable"

    @app.get("/api/v1/admin/system", dependencies=[Depends(ctx.admin_guard)])
    def system_status(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        from . import attachments as att
        objects = att.object_store(settings)
        if objects is None:
            os.makedirs(settings.attachments_dir, exist_ok=True)
            usage = shutil.disk_usage(settings.attachments_dir)
        else:
            usage = None
        since = utcnow() - timedelta(hours=24)
        # Décomptes d'exploitation sur tous les clients, sans contenu : hors de la portée de l'Admin.
        with portee.systeme(db, "état du système : décompte des notifications"):
            failed = db.scalar(select(func.count()).select_from(Notification)
                               .where(Notification.status == "echec", Notification.ts >= since)) or 0
            en_souffrance = boite_envoi.en_souffrance(db)
        silent = [k for k, t in db.execute(select(ApiKey, Tenant).join(Tenant, Tenant.id == ApiKey.tenant_id)).all()
                  if key_view(k, t)["silent"]] + [s for s in db.scalars(select(ServeurPartage)) if key_view(s, None)["silent"]]
        # Export syslog du journal d'audit : curseur, retard et dernière erreur lus dans la base, et non la seule
        # présence d'un réglage [ASVS 5.0 16.3.4]. UDP : « à jour » ne garantit pas la réception.
        export = export_audit.etat(app.state.export_audit, db)
        # Tâches de fond (ADR-0043) : bail, dernier passage, durée et dernière erreur de chacune, lus dans la base.
        etat_taches = taches.etat(db, settings, app.state.taches)
        tache_export = next((t for t in etat_taches["liste"] if t["nom"] == taches.EXPORT), None)
        if tache_export and tache_export["active"] and etat_taches["mode"] != "aucune":
            export["tache"] = True      # l'export est fait par la tâche du registre, dans ce processus ou dans le worker
        return {
            "generated_at": rfc3339(utcnow()),
            "database": "ok" if db.scalar(select(1)) == 1 else "erreur",
            # Avance ou retard de ce processus sur la base (ADR-0048, constat A17). SQLite : null.
            "horloge_ecart_ms": ecart_horloge_ms(db),
            # Processus en marche, et ce qui diffère entre eux (ADR-0048, section 27).
            "instances": instances.etat(db),
            "smtp": "configuré" if settings.smtp_host else "non configuré",
            "clamav": _clamav_state(),
            "syslog": export["etat"],
            "audit_export": export,
            # Contrôle automatique du journal : dernière vérification, rupture éventuelle (numéro de la première
            # entrée en défaut), dernier point de contrôle, journaux de portails rompus.
            "audit_controle": controle_audit.etat(db, settings),
            # Analyse par le modèle local (ADR-0039) : où se trouve le serveur désigné par KERYX_LLM_URL.
            "modele": analyse_llm.etat_reglage(settings),
            "storage": "disque local" if objects is None else ("stockage objet : joignable" if objects.ping() else "stockage objet : injoignable"),
            "disk_free_mb": usage.free // (1024 * 1024) if usage else None,
            "disk_total_mb": usage.total // (1024 * 1024) if usage else None,
            "notifications_failed_24h": failed,
            # Boîte d'envoi (ADR-0041) : notifications ni envoyées ni reprises depuis plus de dix minutes.
            "notifications_en_souffrance": en_souffrance,
            "taches": etat_taches,
            # Rattrapage des alertes de Wazuh 4.x (ADR-0049), par client concerné : des alertes rattrapées disent que
            # la chaîne d'envoi du manager en a perdu ou retardé ; un client coupé n'est plus couvert.
            "rattrapage_w4": {"intervalle_s": settings.rattrapage_poll_s, "delai_s": settings.rattrapage_delai_s,
                              "clients": [{"client": t.key, **wazuh_rattrapage.etat(t)}
                                          for t in db.scalars(select(Tenant).order_by(Tenant.key))
                                          if wazuh_rattrapage.concerne(t)]},
            "silent_sources": len(silent),
            # PDIS IV.2.3.b : moyen secondaire de notification absent, ou pas essayé depuis six mois.
            "sans_moyen_secondaire": sorted(t.key for t in db.scalars(select(Tenant)) if not t.notif_secours_canal_id),
            "secours_a_essayer": sorted(t.key for t in db.scalars(select(Tenant)) if t.notif_secours_canal_id and (
                t.notif_secours_teste_at is None or (utcnow() - as_utc(t.notif_secours_teste_at)).days >= 182)),
            # Battement de cœur manquant (ADR-0032) : la chaîne Wazuh vers Keryx d'un client est peut-être coupée.
            "battements_manquants": sorted(t.key for t in db.scalars(select(Tenant).where(
                Tenant.battement_active.is_(True), Tenant.battement_manquant_at.is_not(None)))),
        }
