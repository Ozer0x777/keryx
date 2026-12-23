"""Portails des clients, vus de la console (ADR-0027, ADR-0037) : déclaration par l'Admin et état de la
synchronisation (dernier échange réussi, retard, file d'envoi, journal d'audit rapatrié).

L'Admin règle l'infrastructure, jamais le contenu : il voit des dates, des nombres et des erreurs de transport, aucune
donnée de ticket (PDIS IV.3.9). Réservé au mode console.
"""
from __future__ import annotations

import base64
import binascii
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import audit, synchro, taches
from .models import Portail, Tenant, User


# Attente du bail de la tâche de synchronisation par une action immédiate (bouton de l'Admin), en secondes.
ATTENTE_BAIL_S = 30


class PortailIn(BaseModel):
    client: str = Field(min_length=1, max_length=16)
    url: str = Field(min_length=8, max_length=300)            # interface de synchronisation (TLS mutuel)
    adresse: str = Field(min_length=8, max_length=300)        # adresse du portail pour les personnes du client
    cle_audit: str | None = Field(default=None, max_length=100)


class PortailPatch(BaseModel):
    url: str | None = Field(default=None, min_length=8, max_length=300)
    adresse: str | None = Field(default=None, min_length=8, max_length=300)
    cle_audit: str | None = Field(default=None, max_length=100)
    actif: bool | None = None
    audit_reprise: bool | None = None       # l'Admin a examiné une rupture du journal : la copie reprend


class ReinitialiserIn(BaseModel):
    confirmer: str = Field(min_length=1, max_length=16)       # clé du client, répétée
    cle_audit: str | None = Field(default=None, max_length=100)   # clé de scellement du portail réinstallé


def _https(url: str, quoi: str) -> str:
    u = urlsplit(url.strip())
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise HTTPException(422, f"{quoi} : adresse HTTPS attendue, sans identifiant ni paramètre.")
    return url.strip().rstrip("/")


def _cle(valeur: str) -> bytes:
    try:
        cle = base64.b64decode(valeur.strip(), validate=True)
    except (binascii.Error, ValueError):
        cle = b""
    if len(cle) != 32:
        raise HTTPException(422, "Clé de scellement du journal attendue : 32 octets en base64 (`keryx portail "
                                 "cle-audit` sur le portail).")
    return cle


def register(app, ctx) -> None:
    get_db, current_user, commit, settings, box = ctx.get_db, ctx.current_user, ctx.commit, ctx.settings, ctx.box

    def synchro_immediate(params: dict) -> dict:
        """Cycle complet d'un portail, sous le bail de la tâche de synchronisation : il ne croise jamais un passage
        de la tâche. Fait par ce processus, ou par le worker en mode worker (ADR-0043)."""
        try:
            with app.state.taches.exclusif(taches.SYNCHRO, attente_s=ATTENTE_BAIL_S):
                r = synchro.synchroniser(app, ctx.SessionLocal, settings, box, params["portail_id"], complet=True)
        except taches.Occupee:
            return {"ok": False, "erreur": "Une synchronisation est déjà en cours : réessayer dans un instant."}
        return {k: r[k] for k in ("ok", "erreur", "envoyes", "retires", "saisies", "audit") if k in r}

    ctx.sorties["synchro_portail"] = synchro_immediate

    def console_seulement() -> None:
        if settings.mode != "console":
            raise HTTPException(409, "Les portails séparés se déclarent sur une console (KERYX_MODE=console).")

    def portail_de(db: DbSession, cle: str) -> Portail:
        t = db.scalars(select(Tenant).where(Tenant.key == cle.upper()[:16])).first()
        p = db.scalars(select(Portail).where(Portail.tenant_id == t.id)).first() if t else None
        if p is None:
            raise HTTPException(404, "Portail introuvable.")
        return p

    @app.get("/api/v1/admin/portails", dependencies=[Depends(ctx.admin_guard)])
    def lister(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        ctx.require_role(user, "admin")
        portails = db.scalars(select(Portail)).all()
        return {"mode": settings.mode, "intervalle_s": settings.sync_interval_s,
                "certificats": bool(settings.sync_ca and settings.sync_cert and settings.sync_key),
                "items": sorted((synchro.etat_portail(db, p) for p in portails), key=lambda x: x["client"])}

    @app.post("/api/v1/admin/portails", status_code=201, dependencies=[Depends(ctx.admin_guard)])
    def declarer(body: PortailIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        ctx.require_role(user, "admin")
        console_seulement()
        t = db.scalars(select(Tenant).where(Tenant.key == body.client.upper())).first()
        if t is None:
            raise HTTPException(404, "Client introuvable.")
        if db.scalars(select(Portail).where(Portail.tenant_id == t.id)).first():
            raise HTTPException(409, "Ce client a déjà un portail.")
        p = Portail(tenant_id=t.id, url=_https(body.url, "Interface de synchronisation"),
                    adresse=_https(body.adresse, "Adresse du portail"))
        db.add(p)
        db.flush()
        if body.cle_audit:
            p.cle_audit = box.encrypt(base64.b64encode(_cle(body.cle_audit)).decode(), f"portail_audit:{p.id}")
        audit.record(db, user.username, "portail.declare", "tenant", t.key, t.id,
                     {"url": p.url, "adresse": p.adresse, "cle_audit": bool(p.cle_audit)})
        commit(db)
        return synchro.etat_portail(db, p)

    @app.patch("/api/v1/admin/portails/{cle}", dependencies=[Depends(ctx.admin_guard)])
    def modifier(cle: str, body: PortailPatch, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        ctx.require_role(user, "admin")
        console_seulement()
        p = portail_de(db, cle)
        changes = {}
        if body.url is not None:
            p.url = changes["url"] = _https(body.url, "Interface de synchronisation")
            p.reconcilie_at = None          # nouvelle adresse : tout est revérifié au prochain cycle
        if body.adresse is not None:
            p.adresse = changes["adresse"] = _https(body.adresse, "Adresse du portail")
        if body.cle_audit is not None:
            p.cle_audit = box.encrypt(base64.b64encode(_cle(body.cle_audit)).decode(), f"portail_audit:{p.id}")
            changes["cle_audit"] = True
        if body.actif is not None:
            p.actif = changes["actif"] = body.actif
        if body.audit_reprise and p.audit_rompu_seq:
            changes["audit_reprise"] = p.audit_rompu_seq
            p.audit_rompu_seq = None
        audit.record(db, user.username, "portail.update", "tenant", cle.upper(), p.tenant_id, changes)
        commit(db)
        return synchro.etat_portail(db, p)

    @app.post("/api/v1/admin/portails/{cle}/reinitialiser", dependencies=[Depends(ctx.admin_guard)])
    def reinitialiser(cle: str, body: ReinitialiserIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Portail réinstallé sur une base neuve : tout lui est renvoyé au prochain cycle (ADR-0037, reprise)."""
        ctx.require_role(user, "admin")
        console_seulement()
        p = portail_de(db, cle)
        if body.confirmer.strip().upper() != cle.upper():
            raise HTTPException(422, "Répéter la clé du client pour confirmer la réinitialisation.")
        if body.cle_audit:
            p.cle_audit = box.encrypt(base64.b64encode(_cle(body.cle_audit)).decode(), f"portail_audit:{p.id}")
        comptes = synchro.reinitialiser(db, p)
        audit.record(db, user.username, "portail.reinitialiser", "tenant", cle.upper(), p.tenant_id,
                     {"generation": p.generation, "cle_audit": bool(body.cle_audit), "comptes_a_reactiver": len(comptes)})
        commit(db)
        r = ctx.sortie("synchro_portail", {"portail_id": p.id}, user.username, delai_s=150)
        db.expire_all()
        return {"ok": r["ok"], "erreur": r.get("erreur"), "envoyes": r.get("envoyes", 0),
                "comptes_a_reactiver": comptes, "etat": synchro.etat_portail(db, p)}

    @app.post("/api/v1/admin/portails/{cle}/synchroniser", dependencies=[Depends(ctx.admin_guard)])
    def synchroniser(cle: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Cycle complet immédiat (tout est comparé, rien n'est renvoyé s'il n'a pas changé)."""
        ctx.require_role(user, "admin")
        console_seulement()
        p = portail_de(db, cle)
        audit.record(db, user.username, "portail.synchroniser", "tenant", cle.upper(), p.tenant_id)
        commit(db)
        r = ctx.sortie("synchro_portail", {"portail_id": p.id}, user.username, delai_s=150)
        db.expire_all()
        return {"ok": r["ok"], "erreur": r.get("erreur"), "envoyes": r.get("envoyes", 0), "retires": r.get("retires", 0),
                "saisies": r.get("saisies", 0), "audit": r.get("audit", 0), "etat": synchro.etat_portail(db, p)}
