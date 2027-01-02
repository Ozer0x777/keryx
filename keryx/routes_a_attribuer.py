"""Alertes d'un serveur Wazuh partagé dont le client n'est pas certain (ADR-0056) : liste, attribution, mise à l'écart.

Réservé aux managers. Une telle alerte peut appartenir à n'importe quel client du serveur : elle n'est montrée qu'à un
manager affecté à TOUS ses clients ; pour un autre compte elle n'existe pas (404). La table est fermée à toute portée
sauf celle du système, que chaque route annonce avec son motif. [PDIS IV.3.8.g ; PRIS IV.3.d]
"""
from __future__ import annotations

import json
import logging

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.orm import Session as DbSession
from starlette.background import BackgroundTask
from fastapi.responses import JSONResponse

from . import audit, portee, serveurs
from .alerte_wazuh import AlertRejected
from .db import verrouiller_ligne
from .ids import rfc3339, utcnow
from .models import AlerteAAttribuer as A
from .models import ServeurPartage, Tenant, User
from .notify import immediat, send_pending

MIN_MOTIF = 10
log = logging.getLogger("keryx.serveurs")


def _alerte(payload: str):
    """Alerte d'origine, ou None si la ligne est abîmée : elle ne doit pas fermer toute la liste."""
    try:
        return json.loads(payload)
    except (ValueError, RecursionError):
        return None


class AttribuerIn(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=100)
    client: str = Field(max_length=16)


class EcarterIn(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=100)
    motif: str = Field(max_length=1000)


def register(app, ctx) -> None:
    get_db, current_user, commit, settings = ctx.get_db, ctx.current_user, ctx.commit, ctx.settings
    require_role, SessionLocal = ctx.require_role, ctx.SessionLocal

    def mes_clients(user: User) -> set[str]:
        require_role(user, "manager")
        return {t.id for t in user.tenants}

    def charger(db: DbSession, ids: list[str], miens: set[str], verrou: bool = False) -> list[A]:
        """Une seule alerte hors du périmètre refuse toute la demande. `verrou` : lignes verrouillées, dans un ordre stable."""
        voir = set(serveurs.visibles(db, miens))
        lignes = [verrouiller_ligne(db, A, i[:36]) if verrou else db.get(A, i[:36]) for i in sorted(set(ids))]
        if any(x is None or x.serveur_id not in voir for x in lignes):
            raise HTTPException(404, "Alerte inconnue ou déjà traitée.")
        return sorted(lignes, key=lambda x: (x.received_at, x.id))

    @app.get("/api/v1/a-attribuer")
    def lister(ecartees: bool = False, limit: int = 50, offset: int = 0, user: User = Depends(current_user),
               db: DbSession = Depends(get_db)):
        """Alertes à attribuer, les plus récentes d'abord ; `ecartees` : celles qu'un manager a écartées. `clients` : ceux
        entre lesquels choisir."""
        miens = mes_clients(user)
        limit, offset = max(1, min(limit, 200)), max(0, offset)
        with portee.systeme(db, "alertes à attribuer : lecture par un manager de tous les clients du serveur"):
            cond = (A.serveur_id.in_(serveurs.visibles(db, miens)), A.ecartee_at.is_not(None) if ecartees else A.ecartee_at.is_(None))
            total = db.scalar(select(func.count()).select_from(A).where(*cond)) or 0
            rows = db.execute(select(A, ServeurPartage).join(ServeurPartage, ServeurPartage.id == A.serveur_id).where(*cond)
                              .order_by(A.received_at.desc(), A.id.desc()).limit(limit).offset(offset)).all()
            choix = {s.id: [{"key": t.key, "name": t.name} for t in serveurs.concernes(db, s)]
                     for s in {x[1] for x in rows}}
            items = [{"id": a.id, "recue_le": rfc3339(a.received_at), "serveur": s.name, "raison": a.raison, "criticite": a.criticite,
                      "rule": {"id": a.rule_id, "description": a.rule_description}, "agent": {"id": a.agent_id, "name": a.agent_name},
                      "clients": choix[s.id], "alerte": _alerte(a.payload),
                      "ecartee": {"le": rfc3339(a.ecartee_at), "par": a.ecartee_par, "motif": a.ecartee_motif} if a.ecartee_at else None}
                     for a, s in rows]
        audit.record(db, user.username, "alertes.a_attribuer_lues", None, None, None, {"nombre": len(items)})
        commit(db)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @app.post("/api/v1/a-attribuer/attribuer")
    def attribuer(body: AttribuerIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Donne des alertes à un client : chacune suit alors le chemin ordinaire (ticket, regroupement, notifications). Une
        transaction par alerte, un résultat par alerte, même si l'une échoue (`echec`, elle reste dans la liste) ; `ignored` : sous le threshold d'entrée, elle reste dans la liste."""
        miens = mes_clients(user)
        client = next((t for t in user.tenants if t.key == body.client.upper()), None)
        if client is None:
            raise HTTPException(422, "Client inconnu ou non affecté.")
        client_id, acteur = client.id, user.username
        with portee.systeme(db, "alertes à attribuer : contrôle avant attribution"):
            lignes = charger(db, body.ids, miens)
            for s in {x.serveur_id for x in lignes}:
                if client_id not in {t.id for t in serveurs.concernes(db, db.get(ServeurPartage, s))}:
                    raise HTTPException(422, "Ce client n'est pas relié à ce serveur Wazuh.")
            ids = [x.id for x in lignes]
        db.rollback()
        out, notifs = [], []
        with portee.session_systeme(SessionLocal, "alertes à attribuer : attribution par un manager") as s:
            for ident in ids:
                validation = False
                try:
                    ligne = verrouiller_ligne(s, A, ident)
                    if ligne is None:          # traitée entre-temps par un autre manager ou par la reprise
                        s.rollback()
                        out.append({"status": "deja_traitee", "ticket": None})
                        continue
                    r = serveurs.remettre(s, settings, ligne, s.get(Tenant, client_id), acteur)
                    envois = immediat(settings, [n.id for n in r.notifications if n.status in ("en_attente", "sans_destinataire")])
                    resultat = {"status": r.status, "ticket": r.ticket.ref if r.ticket else None}
                    validation = True
                    commit(s)
                except AlertRejected as exc:
                    s.rollback()
                    out.append({"status": "refusee", "ticket": None, "detail": str(exc)})
                    continue
                except (OperationalError, PoolTimeoutError):
                    if not out and not validation:
                        raise          # base indisponible dès la première : 503, rien n'est attribué
                    # Le manager doit savoir ce qui est déjà fait : les alertes restantes sont rendues en échec.
                    log.exception("Attribution interrompue : base indisponible")
                    if validation:     # perdue pendant la validation : Keryx ne sait pas si elle a abouti
                        out.append({"status": "echec", "ticket": None, "detail": "Résultat incertain : recharger la liste."})
                    out += [{"status": "echec", "ticket": None, "detail": "Base indisponible : réessayer."}] * (len(ids) - len(out))
                    break
                except Exception:  # noqa: BLE001 - une alerte en échec ne cache pas le sort des autres
                    s.rollback()
                    log.exception("Erreur interne sur une alerte à attribuer")
                    out.append({"status": "echec", "ticket": None, "detail": "Erreur interne."})
                    continue
                notifs += envois
                out.append(resultat)
        return JSONResponse({"items": out}, background=BackgroundTask(send_pending, SessionLocal, settings, notifs) if notifs else None)

    @app.post("/api/v1/a-attribuer/ecarter")
    def ecarter(body: EcarterIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Écarte des alertes, avec un motif : pas de ticket, mais elles restent consultables et attribuables."""
        miens, motif = mes_clients(user), body.motif.strip()
        if len(motif) < MIN_MOTIF:
            raise HTTPException(422, f"Un motif d'au moins {MIN_MOTIF} caractères est obligatoire.")
        with portee.systeme(db, "alertes à attribuer : mise à l'écart par un manager", ecriture=True):
            lignes = [x for x in charger(db, body.ids, miens, verrou=True) if x.ecartee_at is None]
            for x in lignes:
                x.ecartee_at, x.ecartee_par, x.ecartee_motif = utcnow(), user.username, motif
            # Entrée sans client : ni machine, ni règle, ni motif, des empreintes.
            audit.record(db, user.username, "alertes.ecartees", None, None, None, {"alertes_sha256": [x.sha256 for x in lignes]})
        commit(db)
        return {"ecartees": len(lignes)}
