"""Contexte d'un client (ADR-0053) : consignes, périmètre et contacts, écrits en Markdown par l'équipe et montrés sur ses
tickets. Interne au SOC : jamais au client, ni à son portail, ni dans l'export de ses données [PDIS IV.3.8.g].

Chaque enregistrement ajoute une version ; aucune n'est modifiée ni effacée avant la destruction des données du client.
L'interface affiche le Markdown sans jamais l'interpréter comme du HTML (web/src/markdown.js).
"""
from __future__ import annotations

import hashlib

from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from . import audit
from .db import verrouiller_ligne
from .ids import rfc3339
from .models import ContexteClient, Tenant, User

TAILLE_MAX = 20_000
VERSIONS_LISTEES = 100


class ContexteIn(BaseModel):
    markdown: str = Field(max_length=TAILLE_MAX)
    version: int = Field(ge=0)          # version lue par l'auteur ; 0 : aucune

    @field_validator("markdown")
    @classmethod
    def _sans_nul(cls, v: str) -> str:
        if "\x00" in v:                 # refusé par PostgreSQL
            raise ValueError("Le texte contient un caractère nul.")
        return v


def register(app, ctx) -> None:
    get_db, current_user, require_role, commit = ctx.get_db, ctx.current_user, ctx.require_role, ctx.commit

    def client_de(user: User, cle: str) -> Tenant:
        require_role(user, "analyst", "manager")
        tenant = next((t for t in user.tenants if t.key == cle.upper()), None)
        if tenant is None:
            raise HTTPException(404, "Client inconnu.")       # même réponse qu'un client inexistant
        return tenant

    def derniere(db: DbSession, tenant: Tenant) -> ContexteClient | None:
        return db.scalar(select(ContexteClient).where(ContexteClient.tenant_id == tenant.id)
                         .order_by(ContexteClient.version.desc()).limit(1))

    def vue(tenant: Tenant, c: ContexteClient | None) -> dict:
        return {"client": tenant.key, "nom": tenant.name, "version": c.version if c else 0, "markdown": c.markdown if c else "",
                "auteur": c.auteur if c else None, "date": rfc3339(c.created_at) if c else None}

    @app.get("/api/v1/contexte/{client}")
    def lire_contexte(client: str, version: int | None = Query(default=None, ge=1), user: User = Depends(current_user),
                      db: DbSession = Depends(get_db)):
        """Contexte en vigueur, ou une version précise. Pas d'entrée d'audit : lu avec chaque fiche, déjà tracée
        (« ticket.read »)."""
        tenant = client_de(user, client)
        if version is None:
            return vue(tenant, derniere(db, tenant))
        c = db.scalar(select(ContexteClient).where(ContexteClient.tenant_id == tenant.id, ContexteClient.version == version))
        if c is None:
            raise HTTPException(404, "Version inconnue.")
        return vue(tenant, c)

    @app.get("/api/v1/contexte/{client}/versions")
    def versions_contexte(client: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        tenant = client_de(user, client)
        lignes = db.execute(select(ContexteClient.version, ContexteClient.auteur, ContexteClient.created_at,
                                   func.length(ContexteClient.markdown))
                            .where(ContexteClient.tenant_id == tenant.id)
                            .order_by(ContexteClient.version.desc()).limit(VERSIONS_LISTEES)).all()
        return {"items": [{"version": v, "auteur": a, "date": rfc3339(d), "taille": n} for v, a, d, n in lignes]}

    @app.put("/api/v1/contexte/{client}")
    def ecrire_contexte(client: str, body: ContexteIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Nouvelle version. Refusée (409) si une autre personne a enregistré depuis la lecture : rien n'est écrasé."""
        tenant = client_de(user, client)
        verrouiller_ligne(db, Tenant, tenant.id)              # deux enregistrements simultanés : l'un après l'autre
        actuelle = derniere(db, tenant)
        en_vigueur = actuelle.version if actuelle else 0
        if body.version != en_vigueur:
            raise HTTPException(409, f"Le contexte a été modifié entre-temps par {actuelle.auteur if actuelle else 'personne'} "
                                     f"(version {en_vigueur}). Relire cette version avant d'enregistrer.")
        texte = body.markdown.replace("\r\n", "\n").strip()
        if texte == (actuelle.markdown if actuelle else ""):
            return vue(tenant, actuelle)
        c = ContexteClient(tenant_id=tenant.id, version=en_vigueur + 1, markdown=texte, auteur=user.username)
        db.add(c)
        db.flush()
        audit.record(db, user.username, "contexte.modifie", "tenant", tenant.key, tenant.id,
                     {"version": c.version, "taille": len(texte), "sha256": hashlib.sha256(texte.encode()).hexdigest()})
        commit(db)
        return vue(tenant, c)
