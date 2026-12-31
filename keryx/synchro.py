"""Synchronisation de la console vers les portails des clients (ADR-0027, étapes 6 à 8 ; ADR-0037).

Tous les flux partent de la console (PDIS IV.3.8.d ; ADR-0027 décision 3) : la zone d'analyse n'accepte aucune
connexion venant de la zone d'échange. À chaque cycle, pour chaque portail déclaré :

1. la console vient chercher les saisies du client (commentaires, pièces, état du ticket, des actions et des mesures)
   et les rejoue chez elle, par les mêmes fonctions que l'API du mode tout-en-un, au nom du compte du client : mêmes
   contrôles, même assainissement, même antivirus, mêmes entrées au registre et à l'audit ;
2. elle pousse ce qui a changé dans la projection du client (keryx/projection.py), avec un numéro de version par objet
   (un message rejoué ou en retard est ignoré par le portail), et l'accusé de traitement des saisies ;
3. elle rapatrie le journal d'audit du portail et vérifie son scellement (IV.3.9.c).

La notification au client (numéro du ticket seulement, IV.2.3.g) part après l'accusé de réception du portail, ou au
bout de deux minutes avec la mention « portail en retard » (décision 1).
"""
from __future__ import annotations

import base64
import hashlib
import inspect
import io
import json
import logging
import threading
import time
import typing
from collections.abc import Callable
from datetime import datetime, timedelta

import httpx
from fastapi import HTTPException
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field, TypeAdapter, ValidationError
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from . import audit, barriere, boite_envoi, pki, portee, projection, sortie_http
from .ids import as_utc, rfc3339, utcnow
from .models import (
    Attachment,
    AuditPortail,
    Notification,
    Portail,
    PortailMesure,
    RepereInstance,
    SaisieRejouee,
    SyncFile,
    SyncVersion,
    Tenant,
    Ticket,
    User,
)

log = logging.getLogger("keryx.synchro")

ATTENTE_ACCUSE = timedelta(minutes=2)
RECONCILIATION = timedelta(hours=1)
LOT_OBJETS = 400
LOT_OCTETS = 4 * 1024 * 1024
SAISIES_PAR_CYCLE = 50
AUDIT_PAR_APPEL = 1000
# Un objet que le portail ignore (il en a déjà une version égale ou supérieure, que la console n'a pas pu noter) est
# renvoyé dans le même cycle avec un numéro supérieur, ce nombre de fois au plus ; au-delà, le cycle suivant est complet.
REPRISES_IGNORES = 2
VERSION_MAX = 2**31 - 2
# Les numéros de la file d'envoi sont attribués à l'écriture, mais les transactions se valident dans un autre ordre :
# une ligne peut apparaître sous le curseur d'un portail. Les lignes plus récentes que cette fenêtre sont donc relues à
# chaque cycle (l'empreinte évite tout renvoi inutile), et le ménage de la file les garde.
FENETRE_FILE = timedelta(minutes=5)
# Rejeu d'une saisie refusé par une panne de la console (5xx, 429) : la saisie reste en attente sur le portail et est
# réessayée à chaque cycle, pendant ce délai au plus ; ensuite, le refus est définitif.
REPORT_MAX = timedelta(hours=24)
# Contenu d'une pièce rapatriée : borne de lecture au-delà de la taille maximale d'une pièce (enveloppe de l'archive
# chiffrée d'un dépôt isolé), et durée maximale de la lecture.
MARGE_FICHIER = 1024 * 1024
DELAI_FICHIER_S = 300

# Modèles suivis : un changement de l'un d'eux met le ticket (ou le client) concerné dans la file d'envoi.
SUIVI_TICKET = ("Comment", "TicketEvent", "Attachment", "MesureEndiguement", "ActionClient", "Observable")


# ---------------------------------------------------------------------------------------------- file d'envoi
def surveiller(SessionLocal, reveil: threading.Event) -> None:
    """Console : chaque transaction qui touche la projection d'un client dépose une ligne dans la file d'envoi (même
    transaction : rien n'est perdu si la console s'arrête) et réveille la synchronisation après validation."""
    from sqlalchemy import event

    from .models import InboxItem, Timestamp, UserTenant, WazuhAgent, WazuhAgentEvent

    @event.listens_for(SessionLocal, "before_flush")
    def _avant(session, _ctx, _instances):
        lignes: set[tuple[str, str | None]] = set()
        for obj in (*session.new, *session.dirty, *session.deleted):
            nom = type(obj).__name__
            if isinstance(obj, Ticket):
                lignes.add(("ticket", obj.id))
            elif nom in SUIVI_TICKET:
                lignes.add(("ticket", obj.ticket_id))
            elif isinstance(obj, Timestamp) and obj.object_type == "attachment":
                with session.no_autoflush:
                    a = session.get(Attachment, obj.object_id)
                if a is not None:
                    lignes.add(("ticket", a.ticket_id))
            elif isinstance(obj, Tenant):
                lignes.add(("client", obj.id))
            elif isinstance(obj, (User, UserTenant)):
                lignes.add(("comptes", None))
            elif isinstance(obj, (WazuhAgent, WazuhAgentEvent)):
                lignes.add(("parc", obj.tenant_id))
            elif isinstance(obj, (InboxItem, Notification)):
                lignes.add(("cloche", None))
        lignes.discard(("ticket", None))
        for kind, oid in lignes:
            session.add(SyncFile(kind=kind, objet_id=oid))
        if lignes:
            session.info["synchro_reveil"] = True

    @event.listens_for(SessionLocal, "after_commit")
    def _apres(session):
        if session.info.pop("synchro_reveil", False):
            reveil.set()


# ---------------------------------------------------------------------------------------------- rejeu des saisies
def _route(app, method: str, path: str) -> APIRoute:
    for r in app.routes:
        if isinstance(r, APIRoute) and r.path == path and method in r.methods:
            return r
    raise LookupError(path)


def _corps(endpoint, nom: str, valeurs: dict):
    """Instancie le modèle Pydantic du paramètre `nom` de la route (mêmes validations que l'API)."""
    hints = typing.get_type_hints(endpoint)
    return hints[nom](**valeurs)


OPERATIONS = {
    "commentaire": ("POST", "/api/v1/tickets/{ref}/comments"),
    "piece": ("POST", "/api/v1/tickets/{ref}/attachments"),
    "etat_client": ("POST", "/api/v1/tickets/{ref}/etat-client"),
    "action": ("PATCH", "/api/v1/tickets/{ref}/actions-client/{action_id}"),
    "mesure": ("PATCH", "/api/v1/tickets/{ref}/mesures/{mesure_id}"),
}


def rejouer(app, db: DbSession, s: dict, contenu: bytes | None):
    """Rejoue une saisie du client par la route de l'API qui l'aurait traitée en tout-en-un. Lève HTTPException si
    la console la refuse (ticket clos entre-temps, compte désactivé, transition impossible…)."""
    from starlette.datastructures import Headers, UploadFile
    from starlette.requests import Request

    user = db.get(User, s["user_id"])
    if user is None or user.role != "client" or not user.active:
        raise HTTPException(403, "Compte du client inconnu ou désactivé dans la console.")
    t = db.get(Ticket, s["ticket_id"])
    if t is None:
        raise HTTPException(404, "Ticket inconnu de la console.")
    if t.tenant_id not in [x.id for x in user.tenants]:
        raise HTTPException(404, "Ticket hors du scope du compte.")
    method, path = OPERATIONS[s["op"]]
    endpoint = _route(app, method, path).endpoint
    p = dict(s["params"])
    # La charge de la saisie vient du portail : elle repasse les validations que l'API fait sur une requête (corps
    # Pydantic, bornes des champs du formulaire de dépôt). Une charge invalide est un refus (422), comme dans l'API.
    try:
        if s["op"] == "commentaire":
            args = {"body": _corps(endpoint, "body", {"body_html": p["body_html"]})}
        elif s["op"] == "etat_client":
            args = {"body": _corps(endpoint, "body", p)}
        elif s["op"] == "action":
            args = {"action_id": _texte(p.pop("action_id")), "body": _corps(endpoint, "body", p)}
        elif s["op"] == "mesure":
            args = {"mesure_id": _texte(p.pop("mesure_id")), "body": _corps(endpoint, "body", p)}
        elif s["op"] == "piece":
            depot = _DepotRejoue(**p)
            args = {"description": _champ_formulaire(endpoint, "description", depot.description),
                    "method": _champ_formulaire(endpoint, "method", depot.method)}
        else:  # pragma: no cover - refusé par le portail
            raise HTTPException(422, "Opération inconnue.")
    except (ValidationError, KeyError, TypeError) as exc:
        log.warning("Saisie %s du portail : charge invalide (%s).", s["id"], type(exc).__name__)
        raise HTTPException(422, "Saisie invalide : champs absents, mal formés ou hors bornes.") from None
    if s["op"] == "piece":
        if contenu is None or hashlib.sha256(contenu).hexdigest() != depot.sha256:
            raise HTTPException(422, "Contenu de la pièce absent ou hash différent de celle du portail.")
        # « rejeu_portail » : dispense de la limite de débit des dépôts, déjà appliquée sur le portail (upload_attachment).
        req = Request({"type": "http", "method": "POST", "path": "/", "query_string": b"", "state": {"rejeu_portail": True},
                       "headers": [(b"content-length", str(len(contenu) + 1024).encode())]})
        fichier = UploadFile(io.BytesIO(contenu), filename=depot.filename,
                             headers=Headers({"content-type": depot.content_type or "application/octet-stream"}))
        return endpoint(ref=t.ref, request=req, file=fichier, collected_at=depot.collected_at,
                        sensitivity=depot.sensitivity, visible_client=True, embedded=depot.embedded, user=user, db=db, **args)
    res = endpoint(ref=t.ref, user=user, db=db, **args)
    return res if s["op"] == "commentaire" else None


class _DepotRejoue(BaseModel):
    """Charge d'un dépôt de pièce présenté par le portail. Les bornes de la description et de la méthode sont celles
    du formulaire de la route (_champ_formulaire)."""
    filename: str | None = Field(default=None, max_length=1000)
    content_type: str | None = Field(default=None, max_length=200)
    sha256: str = Field(max_length=64)
    description: str
    method: str
    collected_at: datetime
    sensitivity: str | None = Field(default=None, max_length=64)
    embedded: bool = False


def _champ_formulaire(endpoint, nom: str, valeur: str) -> str:
    """Valide un champ de formulaire avec les bornes déclarées par la route (Form(min_length=..., max_length=...)) :
    appelée comme une fonction, la route ne les contrôle pas elle-même."""
    champ = inspect.signature(endpoint).parameters[nom].default
    return TypeAdapter(typing.Annotated[str, *champ.metadata]).validate_python(valeur)


def _texte(valeur) -> str:
    if not isinstance(valeur, str):
        raise TypeError("identifiant non textuel")
    return valeur


class _SaisieRecue(BaseModel):
    """Forme d'une saisie rendue par /sync/v1/saisies : ce que la console lit avant tout rejeu."""
    id: str = Field(min_length=1, max_length=36)
    op: typing.Literal["commentaire", "piece", "etat_client", "action", "mesure"]
    user_id: str = Field(max_length=36)
    username: str | None = Field(default=None, max_length=200)
    piece_id: str | None = Field(default=None, max_length=36)
    ticket_id: str | None = Field(default=None, max_length=36)
    params: dict
    created_at: str | None = Field(default=None, max_length=40)


def _objet_json(r, quoi: str) -> dict:
    """Réponse d'un portail : un objet JSON, sinon ValueError (réponse inattendue, notée sur ce portail)."""
    corps = r.json()
    if not isinstance(corps, dict):
        raise ValueError(f"{quoi} : réponse du portail qui n'est pas un objet JSON")
    return corps


def _liste(corps: dict, cle: str, quoi: str) -> list:
    v = corps.get(cle, [])
    if not isinstance(v, list):
        raise ValueError(f"{quoi} : « {cle} » n'est pas une liste")
    return v


TROP_VOLUMINEUX = "Fichier trop volumineux pour être rapatrié du portail."


class ArchiveIllisible(ValueError):
    """Archive chiffrée d'un dépôt isolé que la console ne sait pas ouvrir."""


def _ouvrir_archive(data: bytes, mot_de_passe: str, limite: int) -> bytes:
    """Dépôt isolé sur le portail (quarantaine, non analysable) : transmis dans son archive chiffrée, ouvert en mémoire
    par la console pour être analysé de nouveau (jamais écrit en clair). Au plus `limite` octets sont décompressés :
    la taille annoncée par l'archive est regardée avant l'ouverture, et la lecture est bornée (HTTPException 413).
    Lève ArchiveIllisible si l'archive ne s'ouvre pas."""
    import pyzipper
    try:
        with pyzipper.AESZipFile(io.BytesIO(data)) as z:
            z.setpassword(mot_de_passe.encode())
            info = z.getinfo("echantillon.bin")
            if info.file_size > limite:
                raise HTTPException(413, TROP_VOLUMINEUX)
            with z.open(info) as f:
                clair = f.read(limite + 1)
    except HTTPException:
        raise
    except Exception as exc:
        # Mot de passe de quarantaine différent entre la console et le portail, ou archive altérée : le dépôt du
        # client n'est pas refusé (le portail le détruirait), l'erreur est notée sur le portail jusqu'à correction.
        raise ArchiveIllisible(type(exc).__name__) from None
    if len(clair) > limite:
        raise HTTPException(413, TROP_VOLUMINEUX)
    return clair


def _lire_fichier(http, sni: dict, saisie_id: str, settings) -> bytes:
    """Contenu d'une pièce déposée sur le portail, lu en flux et borné : la taille maximale d'une pièce, plus une
    marge pour l'enveloppe de l'archive d'un dépôt isolé. Un portail ne fait pas lire à la console plus que cela, ni
    décompresser plus que la taille maximale d'une pièce (HTTPException 413 : la saisie est refusée)."""
    limite = settings.max_attachment_bytes
    with http.stream("GET", f"/sync/v1/saisies/{saisie_id}/fichier", extensions=sni) as f:
        f.raise_for_status()
        try:
            contenu = sortie_http.lire_borne_httpx(f, limite + MARGE_FICHIER, time.monotonic() + DELAI_FICHIER_S)
        except sortie_http.ReponseTropGrande:
            raise HTTPException(413, TROP_VOLUMINEUX) from None
        isole = f.headers.get("x-keryx-isole") == "1"
    if isole:
        contenu = _ouvrir_archive(contenu, settings.quarantine_password, limite)
    return contenu


def _a_reessayer(db: DbSession, tenant_id: str, saisie_id: str) -> tuple[bool, bool]:
    """Rejeu arrêté par une panne de la console. Rend (à réessayer, premier report). Le premier échec est gardé en base :
    le délai est le même pour tous les workers et survit à un redémarrage (ADR-0048, section 25). L'appelant valide."""
    cle = f"{tenant_id}:{saisie_id}"
    repere = db.get(RepereInstance, ("saisie_reportee", cle))
    if repere is None:
        db.add(RepereInstance(usage="saisie_reportee", cle=cle))
        db.flush()
        return REPORT_MAX > timedelta(0), True
    return utcnow() - as_utc(repere.created_at) < REPORT_MAX, False


def _oublier_report(db: DbSession, tenant_id: str, saisie_id: str) -> None:
    db.execute(delete(RepereInstance).where(RepereInstance.usage == "saisie_reportee",
                                            RepereInstance.cle == f"{tenant_id}:{saisie_id}"))


def _accuse(marque: SaisieRejouee) -> dict:
    """Accusé d'une saisie déjà rejouée : la réponse rendue la première fois."""
    return {"id": marque.saisie_id, "etat": marque.etat, **({"motif": marque.motif} if marque.motif else {})}


def _deja_rejouee(db: DbSession, tenant_id: str, saisie_id: str) -> SaisieRejouee | None:
    """Marque d'une saisie déjà rejouée, relue hors de toute transaction ouverte (rien n'est gardé verrouillé pendant
    l'échange suivant avec le portail)."""
    marque = db.get(SaisieRejouee, (tenant_id, saisie_id))
    db.rollback()
    return marque


def _marquer(db: DbSession, tenant_id: str, saisie_id: str, etat: str, motif: str | None = None) -> SaisieRejouee | None:
    """Inscrit la saisie comme rejouée, dans la transaction du rejeu : validée avec lui ou pas du tout. None : la
    contrainte d'unicité l'a refusée, une autre synchronisation a rejoué cette saisie entre-temps."""
    marque = SaisieRejouee(tenant_id=tenant_id, saisie_id=saisie_id, etat=etat, motif=motif)
    db.add(marque)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        return None
    return marque


def rapatrier_saisies(app, SessionLocal, settings, http, sni: dict, tenant_id: str) -> list[dict]:
    """Rejoue les saisies en attente sur le portail, dans leur ordre ; renvoie l'accusé de chacune.

    Rejeu idempotent (ADR-0041) : le portail présente une saisie tant qu'il n'a pas reçu son accusé. Si l'accusé s'est
    perdu (délai dépassé, coupure, console arrêtée entre le rejeu et la poussée) ou si deux synchronisations du même
    portail se croisent, la saisie revient alors qu'elle est déjà rejouée. Chaque rejeu inscrit l'identifiant de la
    saisie dans `saisies_rejouees` (clé unique par client), dans la transaction qui applique la saisie ; une saisie
    déjà inscrite n'est pas rejouée, son accusé d'origine est rendu : ni commentaire, ni pièce, ni action en double."""
    db = portee.session_systeme(SessionLocal, "synchronisation des portails")
    try:
        r = http.get("/sync/v1/saisies", params={"limite": SAISIES_PAR_CYCLE}, extensions=sni)
        r.raise_for_status()
        # La forme de chaque saisie est contrôlée avant tout rejeu (ValidationError est une ValueError : réponse
        # inattendue, notée sur ce portail).
        saisies = [_SaisieRecue.model_validate(x).model_dump()
                   for x in _liste(_objet_json(r, "saisies"), "items", "saisies")]
        accuses = []
        bloques, limite = _a_refuser(db, tenant_id)
        # Pièce provisoire du portail -> pièce de la console : une image insérée dans un commentaire est déposée avant
        # lui ; son adresse est remplacée dans le commentaire rejoué.
        remplacees: dict[str, str] = {}

        def deja(marque: SaisieRejouee, s: dict) -> None:
            if s["op"] == "piece" and s.get("piece_id") and marque.objet_id:
                remplacees[s["piece_id"]] = marque.objet_id
            accuses.append(_accuse(marque))
            log.info("Saisie %s du portail déjà rejouée : accusé d'origine rendu, sans nouveau rejeu.", s["id"])

        for s in saisies:
            marque = _deja_rejouee(db, tenant_id, s["id"])
            if marque is not None:
                deja(marque, s)
                continue
            if s["op"] == "commentaire":
                html = s["params"].get("body_html", "")
                if isinstance(html, str):
                    for ancien, nouveau in remplacees.items():
                        html = html.replace(f"/api/v1/attachments/{ancien}/content", f"/api/v1/attachments/{nouveau}/content")
                    s["params"]["body_html"] = html
            contenu, refus_fichier = None, None
            if s["op"] == "piece":
                try:
                    contenu = _lire_fichier(http, sni, s["id"], settings)
                except HTTPException as exc:           # fichier démesuré : refus, plus bas
                    refus_fichier = exc
            t = db.get(Ticket, s.get("ticket_id") or "")
            if t is None or t.tenant_id != tenant_id:
                db.rollback()
                accuses.append({"id": s["id"], "etat": "refusee", "motif": "Ticket hors du client de ce portail."})
                continue
            if s.get("user_id") in bloques and _apres(s.get("created_at"), limite):
                refus_fichier = HTTPException(403, "Compte remis à zéro après le retour en arrière du portail : saisie "
                                                   "faite avec un ancien secret, non rejouée.")
            # La marque est écrite avant le rejeu : la route rejouée valide elle-même sa transaction, marque comprise.
            marque = _marquer(db, tenant_id, s["id"], "appliquee")
            if marque is None:
                autre = _deja_rejouee(db, tenant_id, s["id"])
                if autre is not None:
                    deja(autre, s)
                continue
            try:
                if refus_fichier is not None:
                    raise refus_fichier
                res = rejouer(app, db, s, contenu)
                if s["op"] == "piece" and s.get("piece_id") and isinstance(res, dict) and res.get("id"):
                    remplacees[s["piece_id"]] = res["id"]
                    marque.objet_id = res["id"]
                audit.record(db, "keryx", "portail.saisie", "ticket", t.ref, tenant_id,
                             {"op": s["op"], "compte": s.get("username"), "saisie": s["id"], "saisie_le": s["created_at"]})
                _oublier_report(db, tenant_id, s["id"])
                db.commit()
                accuses.append({"id": s["id"], "etat": "appliquee"})
            except HTTPException as exc:
                db.rollback()
                motif = str(exc.detail)[:300]
                if exc.status_code >= 500 or exc.status_code == 429:
                    # Panne de la console (stockage des pièces, antivirus…), pas un refus : rien n'est marqué, la
                    # saisie reste en attente sur le portail, qui garde le dépôt du client. Les saisies suivantes
                    # attendent aussi, pour être rejouées dans leur ordre au prochain cycle.
                    encore, premier = _a_reessayer(db, tenant_id, s["id"])
                    if encore:
                        log.warning("Saisie %s du portail : rejeu remis au prochain cycle (%s : %s).",
                                    s["id"], exc.status_code, motif)
                        if premier:
                            audit.record(db, "keryx", "portail.saisie_reportee", "ticket", t.ref, tenant_id,
                                         {"op": s["op"], "compte": s.get("username"), "saisie": s["id"], "motif": motif})
                            db.commit()
                        else:
                            db.rollback()
                        break
                marque = _marquer(db, tenant_id, s["id"], "refusee", motif)
                if marque is None:
                    autre = _deja_rejouee(db, tenant_id, s["id"])
                    if autre is not None:
                        deja(autre, s)
                    continue
                audit.record(db, "keryx", "portail.saisie_refusee", "ticket", t.ref, tenant_id,
                             {"op": s["op"], "compte": s.get("username"), "saisie": s["id"], "motif": motif})
                db.add(_evenement_refus(t, s, motif))
                _oublier_report(db, tenant_id, s["id"])
                db.commit()
                accuses.append({"id": s["id"], "etat": "refusee", "motif": motif})
        return accuses
    finally:
        db.close()


def _evenement_refus(t: Ticket, s: dict, motif: str):
    from .models import TicketEvent
    return TicketEvent(ticket_id=t.id, actor="keryx", action="saisie_refusee", visible_client=True,
                       details={"op": s["op"], "motif": motif, "saisie_le": s["created_at"]})


# ---------------------------------------------------------------------------------------------- poussée
def _a_pousser(db: DbSession, p: Portail, tenant: Tenant, complet: bool) -> tuple[list, list, int | None]:
    """Objets à envoyer (changés depuis le dernier envoi) et objets à retirer du portail. Renvoie aussi le dernier
    numéro de la file d'envoi pris en compte."""
    curseur = p.file_curseur or 0
    # Au-delà du curseur, et aussi les lignes récentes passées sous lui (transaction validée après une autre de
    # numéro supérieur, FENETRE_FILE). Le curseur ne recule jamais.
    file = db.scalars(select(SyncFile).where(or_(SyncFile.id > curseur, SyncFile.created_at >= utcnow() - FENETRE_FILE))
                      .order_by(SyncFile.id)).all()
    fin = max(file[-1].id, curseur) if file else p.file_curseur
    comptes_ids = {u.id for u in projection.comptes_du_client(db, tenant.id)}
    if complet:
        courants = list(projection.objets(db, tenant))

        def retirable(kind, v):
            return True
    else:
        ids = {f.objet_id for f in file if f.kind == "ticket"}
        tickets = set(db.scalars(select(Ticket.id).where(Ticket.id.in_(ids), Ticket.tenant_id == tenant.id))) if ids else set()
        kinds = {f.kind for f in file if f.kind != "ticket" and f.objet_id in (None, tenant.id)}
        if not tickets and not kinds:
            return [], [], fin
        courants, complets = [], set()
        if tickets or kinds & {"client", "comptes"}:
            # Le client, les personnes nommées dans ces tickets et la liste complète des comptes du client.
            courants += list(projection.objets(db, tenant, tickets=tickets))
        if "comptes" in kinds:
            complets.add("compte")
        if "parc" in kinds:
            courants += list(projection.parc(db, tenant))
            complets |= {"agent", "agent_etat"}
        if "cloche" in kinds:
            courants += list(projection.cloche_et_notifications(db, tenant))
            complets |= {"cloche", "notification"}

        def retirable(kind, v):
            return kind in complets or (kind in projection.TYPES_DE_TICKET and v.ticket_id in tickets)
    envoyes = {(v.type, v.objet_id): v for v in db.scalars(select(SyncVersion).where(SyncVersion.tenant_id == tenant.id))}
    vus, envois = set(), []
    for kind, oid, data in courants:
        if (kind, oid) in vus:
            continue
        vus.add((kind, oid))
        emp = projection.empreinte(data)
        v = envoyes.get((kind, oid))
        contenu = None
        if kind == "piece":
            a = db.get(Attachment, oid)
            # Un fichier déposé par le client a transité : il ne reste pas sur le portail (R57). Une image insérée dans
            # un commentaire fait partie de l'échange affiché : elle y revient, comme le commentaire.
            if projection.contenu_projete(a) and (a.uploaded_by not in comptes_ids or a.kind == "image"):
                if v is None or v.contenu != a.sha256:
                    contenu = a
            elif v is not None and v.contenu:
                data = {**data}
                contenu = False                          # le portail retire le contenu (pièce restituée, détruite…)
        if v is not None and v.empreinte == emp and contenu is None:
            continue
        envois.append({"type": kind, "id": oid, "version": (v.version if v else 0) + 1, "data": data,
                       "ticket_id": data.get("ticket_id") or (oid if kind == "ticket" else None),
                       "_empreinte": emp, "_contenu": contenu})
    retraits = []
    for (kind, oid), v in envoyes.items():
        if (kind, oid) in vus or v.supprime or not retirable(kind, v):
            continue
        retraits.append({"type": kind, "id": oid, "version": v.version + 1, "data": None, "ticket_id": v.ticket_id})
    return envois, retraits, fin


def _lots(objets: list, settings) -> list[list]:
    lots, courant, taille = [], [], 0
    for o in objets:
        if o.get("_contenu"):
            if courant:
                lots.append(courant)
                courant, taille = [], 0
            lots.append([o])                      # une pièce et son contenu voyagent seules
            continue
        t = len(json.dumps(o["data"], default=str)) if o["data"] else 50
        if courant and (len(courant) >= LOT_OBJETS or taille + t > LOT_OCTETS):
            lots.append(courant)
            courant, taille = [], 0
        courant.append(o)
        taille += t
    if courant:
        lots.append(courant)
    return lots


def pousser(SessionLocal, settings, http, sni: dict, portail_id: str, accuses: list[dict], complet: bool) -> dict:
    db = portee.session_systeme(SessionLocal, "synchronisation des portails")
    try:
        p = db.get(Portail, portail_id)
        tenant = db.get(Tenant, p.tenant_id)
        envois, retraits, fin = _a_pousser(db, p, tenant, complet)
        ordre = {k: i for i, k in enumerate(projection.ORDRE)}
        objets = sorted(envois, key=lambda o: ordre[o["type"]]) + sorted(retraits, key=lambda o: -ordre[o["type"]])
        recus, differes = set(), set()
        a_envoyer, premier = objets, True
        if objets or accuses:            # un accusé fait effacer la saisie sur le portail : elle doit être sur le réplica
            barriere.attendre(SessionLocal, settings, "portail")
        for _passe in range(1 + REPRISES_IGNORES):
            ignores = []
            for lot in _lots(a_envoyer, settings) or ([[]] if premier else []):
                corps = {"objets": [_message(settings, o) for o in lot]}
                if premier:
                    corps["saisies_traitees"] = accuses
                    premier = False
                r = http.post("/sync/v1/objets", json=corps, extensions=sni)
                r.raise_for_status()
                rep = _objet_json(r, "objets")
                appliques = {x for x in _liste(rep, "appliques", "objets") if isinstance(x, str)}
                refuses = {x for x in _liste(rep, "ignores", "objets") if isinstance(x, str)}
                remis = {x for x in _liste(rep, "differes", "objets") if isinstance(x, str)}
                versions = rep.get("versions") if isinstance(rep.get("versions"), dict) else {}
                for o in lot:
                    cle = f"{o['type']}:{o['id']}"
                    if cle in appliques:
                        _noter(db, tenant.id, o)
                        if o["type"] == "ticket":
                            recus.add(o["id"])
                    elif cle in refuses:
                        # Le portail a déjà cette version ou une version supérieure : il a appliqué un envoi que la
                        # console n'a pas pu noter (réponse perdue, arrêt avant la validation). Ce contenu-ci n'est
                        # PAS appliqué : seule la version est notée, jamais l'empreinte, et l'objet repart avec un
                        # numéro supérieur à celui du portail (rendu par un portail à jour, sinon le suivant).
                        connue = versions.get(cle)
                        if type(connue) is int and o["version"] < connue <= VERSION_MAX:
                            o["version"] = connue
                        _noter_version(db, tenant.id, o)
                        ignores.append({**o, "version": o["version"] + 1})
                    elif cle in remis:
                        differes.add(o.get("ticket_id"))
            a_envoyer = ignores
            if not a_envoyer:
                break
        for tid in differes - {None}:
            db.add(SyncFile(kind="ticket", objet_id=tid))      # renvoyé après le prochain rapatriement des saisies
        p.file_curseur = fin
        if a_envoyer:
            # Encore ignorés après les reprises : le prochain cycle compare tout et les renvoie.
            log.warning("Portail %s : %d objet(s) encore ignoré(s) après %d reprise(s), comparaison complète au "
                        "prochain cycle.", tenant.key, len(a_envoyer), REPRISES_IGNORES)
            p.reconcilie_at = None
        elif complet:
            p.reconcilie_at = utcnow()
        db.commit()
        return {"envoyes": len(envois), "retires": len(retraits), "tickets_recus": recus, "differes": len(differes)}
    finally:
        db.close()


def _message(settings, o: dict) -> dict:
    m = {"type": o["type"], "id": o["id"], "version": o["version"], "data": o["data"]}
    c = o.get("_contenu")
    if c is False:
        m["sans_contenu"] = True
    elif c is not None:
        m["contenu"] = base64.b64encode(projection.lire_contenu(settings, c)).decode("ascii")
    return m


def _noter(db: DbSession, tenant_id: str, o: dict) -> None:
    v = db.get(SyncVersion, (tenant_id, o["type"], o["id"]))
    if v is None:
        v = SyncVersion(tenant_id=tenant_id, type=o["type"], objet_id=o["id"])
        db.add(v)
    v.version, v.ticket_id = o["version"], o.get("ticket_id")
    v.supprime = o["data"] is None
    v.empreinte = None if v.supprime else o.get("_empreinte")
    c = o.get("_contenu")
    if c is False:
        v.contenu = None
    elif c is not None:
        v.contenu = c.sha256


def _noter_version(db: DbSession, tenant_id: str, o: dict) -> None:
    """Objet ignoré par le portail : la console retient seulement que ce numéro de version est pris. L'empreinte est
    oubliée, pour que l'objet reste à envoyer tant que le portail ne l'a pas appliqué."""
    v = db.get(SyncVersion, (tenant_id, o["type"], o["id"]))
    if v is None:
        v = SyncVersion(tenant_id=tenant_id, type=o["type"], objet_id=o["id"], version=0, ticket_id=o.get("ticket_id"),
                        supprime=False)
        db.add(v)
    v.version = max(v.version or 0, o["version"])
    v.empreinte = None


# ---------------------------------------------------------------------------------------------- notifications
def portail_actif(db: DbSession, tenant_id: str) -> bool:
    return db.scalar(select(func.count()).select_from(Portail).where(Portail.tenant_id == tenant_id,
                                                                      Portail.actif.is_(True))) > 0


def liberer_notifications(SessionLocal, settings, tickets_recus: set[str] | None) -> list[str]:
    """Notifications au client retenues jusqu'à l'accusé du portail (décision 1) : libérées pour les tickets reçus,
    et pour toutes celles qui attendent depuis plus de deux minutes (mention « portail en retard »). La libération
    est une mise à jour conditionnelle : deux synchronisations qui se croisent ne libèrent pas deux fois la même."""
    db = portee.session_systeme(SessionLocal, "synchronisation des portails")
    try:
        limite = utcnow() - ATTENTE_ACCUSE
        prets = []
        for n in db.scalars(select(Notification).where(Notification.status == "attente_portail")).all():
            if tickets_recus and n.ticket_id in tickets_recus:
                etat = "recu"
            elif as_utc(n.ts) <= limite:
                etat = "retard"
            else:
                continue
            if not db.execute(update(Notification).where(Notification.id == n.id, Notification.status == "attente_portail")
                              .values(status="en_attente", portail=etat)
                              .execution_options(synchronize_session=False)).rowcount:
                continue
            boite_envoi.signaler(db, n.id)
            if etat == "retard":
                audit.record(db, "keryx", "notification.portail_retard", "notification", n.id, n.tenant_id,
                             {"attente_s": int((utcnow() - as_utc(n.ts)).total_seconds())})
            prets.append(n.id)
        db.commit()
    finally:
        db.close()
    if prets:
        from .notify import send_pending
        send_pending(SessionLocal, settings, prets)
    return prets


# ---------------------------------------------------------------------------------------------- audit du portail
def rapatrier_audit(SessionLocal, box, http, sni: dict, portail_id: str) -> int:
    """Journal d'audit du portail (connexions et actions de ses comptes) : copié dans la console, scellement vérifié
    avec la clé de scellement du portail (`keryx portail cle-audit` sur le portail). Une rupture arrête la copie et
    reste signalée à l'Admin jusqu'à examen."""
    db = portee.session_systeme(SessionLocal, "synchronisation des portails")
    try:
        p = db.get(Portail, portail_id)
        if p.audit_rompu_seq:
            return 0
        dernier = db.scalars(select(AuditPortail).where(AuditPortail.tenant_id == p.tenant_id,
                                                        AuditPortail.generation == p.generation)
                             .order_by(AuditPortail.seq.desc()).limit(1)).first()
        # Après un retour en arrière, la copie de l'installation suivante part du point commun (`_traiter_recul`).
        seq, prev = (dernier.seq, dernier.hash) if dernier else ((p.audit_base_seq or 0, p.audit_base_hash)
                                                                if p.audit_base_hash else (0, audit.GENESIS))
        r = http.get("/sync/v1/audit", params={"apres": seq, "limite": AUDIT_PAR_APPEL}, extensions=sni)
        r.raise_for_status()
        cle = base64.b64decode(box.decrypt(p.cle_audit, f"portail_audit:{p.id}")) if p.cle_audit else None
        n = 0
        for e in _liste(_objet_json(r, "journal"), "items", "journal"):
            if not isinstance(e, dict):
                raise ValueError("journal : entrée qui n'est pas un objet JSON")
            ok = e["seq"] == seq + 1 and e["prev_hash"] == prev
            # Date et sceaux bien formés, même sans clé de vérification : une entrée qui porterait des caractères de
            # contrôle ou une ligne syslog entière est refusée avant d'être copiée (revue M2).
            ok = ok and audit.date_bien_formee(e.get("ts")) and audit.sceau_bien_forme(e.get("hash")) \
                and audit.sceau_bien_forme(e.get("prev_hash"))
            if ok and cle is not None:
                ok = audit.verifier_sceau(cle, e)
            if not ok:
                p.audit_rompu_seq = e["seq"]
                audit.record(db, "keryx", "portail.audit_rompu", "tenant", None, p.tenant_id, {"seq": e["seq"]})
                break
            db.add(AuditPortail(tenant_id=p.tenant_id, generation=p.generation, seq=e["seq"], ts=e["ts"], actor=e["actor"][:120],
                                action=e["action"][:64], object_type=e.get("object_type"), object_id=e.get("object_id"),
                                details=e.get("details") or {}, prev_hash=e["prev_hash"], hash=e["hash"],
                                verifie=cle is not None))
            seq, prev, n = e["seq"], e["hash"], n + 1
        db.commit()
        return n
    finally:
        db.close()


# ---------------------------------------------------------------------------------------------- portail revenu en arrière
# Actions du journal du portail qui changent un secret de compte : après un retour en arrière, le portail a perdu
# ces changements, et l'ancien secret y redevient valable (ADR-0048, sections 16.2 et 16.4). S'y ajoute la connexion
# par un code de secours (consommé : à nouveau valable sur le portail revenu en arrière).
SECRETS_DE_COMPTE = ("auth.password_changed", "auth.enroll_done", "auth.webauthn_registered", "auth.webauthn_removed",
                     "auth.recovery_codes_regenerated", "auth.sessions_revoked_others")
RECUL_REPETE = timedelta(hours=1)        # second retour en arrière dans ce délai : tous les comptes remis à zéro, à examiner
RECUL_INTERVALLE = timedelta(minutes=5)  # au plus un renvoi complet par intervalle (portail qui reviendrait sans cesse)


class PortailAExaminer(ValueError):
    """Portail revenu en arrière encore une fois juste après un renvoi complet : ce cycle s'arrête, le suivant le
    rattrapera (au plus un renvoi complet par RECUL_INTERVALLE)."""


def _entree_portail(http, sni: dict, seq: int) -> dict | None:
    """Entrée n° seq du journal du portail, ou None s'il ne l'a pas."""
    if seq < 1:
        return None
    r = http.get("/sync/v1/audit", params={"apres": seq - 1, "limite": 1}, extensions=sni)
    r.raise_for_status()
    items = _liste(_objet_json(r, "journal"), "items", "journal")
    e = items[0] if items else None
    return e if isinstance(e, dict) and e.get("seq") == seq else None


def _derniere_copiee(db: DbSession, p: Portail) -> tuple[int, str] | None:
    """Dernière entrée connue de la chaîne de l'installation en cours : la dernière copiée, sinon le point de départ
    de la copie (point commun d'un retour en arrière), sinon rien."""
    d = db.scalars(select(AuditPortail).where(AuditPortail.tenant_id == p.tenant_id,
                                              AuditPortail.generation == p.generation)
                   .order_by(AuditPortail.seq.desc()).limit(1)).first()
    if d is not None:
        return d.seq, d.hash
    if p.audit_base_seq and p.audit_base_hash:
        return p.audit_base_seq, p.audit_base_hash
    return None


def _sceau_copie(db: DbSession, p: Portail, k: int) -> str | None:
    if k == (p.audit_base_seq or 0) and p.audit_base_hash:
        return p.audit_base_hash
    c = db.get(AuditPortail, (p.tenant_id, p.generation, k))
    return c.hash if c is not None else None


def _point_commun(db: DbSession, p: Portail, http, sni: dict, haut: int) -> int | None:
    """Plus grand numéro, jusqu'à haut, où l'entrée du portail porte le même sceau que la copie de la console. Chaque
    sceau couvre le précédent : une fois les deux chaînes séparées, elles ne se rejoignent plus, d'où la recherche par
    dichotomie (une trentaine d'appels au plus). None : le portail est revenu avant le début de la copie de cette
    installation, le point commun n'est pas connu."""
    bas = p.audit_base_seq or 0
    if bas:
        e = _entree_portail(http, sni, bas)
        if e is None or e.get("hash") != p.audit_base_hash:
            return None
    while bas < haut:
        k = (bas + haut + 1) // 2
        sceau = _sceau_copie(db, p, k)
        e = _entree_portail(http, sni, k) if sceau is not None else None
        if e is not None and e.get("hash") == sceau:
            bas = k
        else:
            haut = k - 1
    return bas


def detecter_recul(SessionLocal, http, sni: dict, portail_id: str, tete) -> dict | None:
    """Portail revenu en arrière : restauré d'une sauvegarde, ou redémarré sur une copie plus ancienne de son disque.
    La console ne compare ce qu'elle envoie qu'à son propre dernier envoi : sans ce contrôle, elle ne renverrait pas
    ce que le portail a perdu (un compte désactivé depuis y redeviendrait actif) et un ancien mot de passe ou un ancien
    second facteur y resterait valable.

    Référence : la plus haute entrée connue de la chaîne de l'installation (dernière copiée, ou plus haute tête vue
    par `/sync/v1/etat` quand la copie est en retard). Le portail doit encore l'avoir, avec le même sceau ; sinon il
    est revenu en arrière. La tête annoncée seule ne suffit pas à conclure (deux cycles qui se croisent après la perte
    du bail). Une rupture du scellement en cours d'examen n'est pas traitée ici : l'Admin la reprend d'abord.
    [PDIS IV.3.6, IV.3.9.c, IV.3.13.c ; ADR-0048, section 16.4]"""
    db = portee.session_systeme(SessionLocal, "synchronisation des portails")
    try:
        p = db.get(Portail, portail_id)
        if p.audit_rompu_seq or type(tete) is not int or tete < 0:
            return None
        ref = _derniere_copiee(db, p)
        if p.tete_vue_seq and p.tete_vue_hash and (ref is None or p.tete_vue_seq > ref[0]):
            ref = (p.tete_vue_seq, p.tete_vue_hash)
        if ref is not None:
            e = _entree_portail(http, sni, ref[0])
            if e is None or e.get("hash") != ref[1]:
                return _traiter_recul(db, p, http, sni, tete, ref[0])
        if tete > (ref[0] if ref else 0):
            # Copie en retard : la tête vue sert de référence au prochain cycle.
            e = _entree_portail(http, sni, tete)
            if e is not None and audit.sceau_bien_forme(e.get("hash")):
                p.tete_vue_seq, p.tete_vue_hash = tete, e["hash"]
                db.commit()
        return None
    finally:
        db.close()


def _comptes_touches(db: DbSession, p: Portail, commun: int | None) -> set[str]:
    """Comptes dont un secret a changé sur le portail après le point commun, d'après la copie de son journal. Point
    commun inconnu : tous les comptes du client."""
    if commun is None:
        return {u.id for u in projection.comptes_du_client(db, p.tenant_id)}
    ids = set()
    for action, oid, details in db.execute(select(AuditPortail.action, AuditPortail.object_id, AuditPortail.details).where(
            AuditPortail.tenant_id == p.tenant_id, AuditPortail.generation == p.generation, AuditPortail.seq > commun,
            AuditPortail.object_type == "user",
            AuditPortail.action.in_((*SECRETS_DE_COMPTE, "auth.login_success")))):
        if action != "auth.login_success" or (details or {}).get("method") == "recovery_code":
            ids.add(oid)
    return ids


def _traiter_recul(db: DbSession, p: Portail, http, sni: dict, tete: int, reference: int) -> dict | None:
    """Tout renvoyer (retraits compris), et remettre à zéro les seuls comptes dont un secret a changé sur le portail
    après le point commun : leur nouvelle génération d'activation fait effacer au portail mot de passe, second facteur,
    codes de secours, clés WebAuthn et sessions ; ils se réactivent avec un nouveau code, et leurs saisies faites
    depuis le point commun sont refusées. Le journal copié de l'installation est gardé tel quel, partie perdue par le
    portail comprise (preuve) ; la suite est copiée sous le numéro d'installation suivant, à partir du point commun.
    Un second retour en arrière en moins d'une heure n'est pas traité : la synchronisation s'arrête jusqu'à l'examen
    de l'Admin (portail défaillant ou compromis, qui ferait sinon tout renvoyer à chaque cycle)."""
    tenant = db.get(Tenant, p.tenant_id)
    repete = bool(p.recul_at and as_utc(p.recul_at) > utcnow() - RECUL_REPETE)
    if repete and as_utc(p.recul_at) > utcnow() - RECUL_INTERVALLE:
        # Encore revenu en arrière juste après un renvoi complet : ni rapatriement ni envoi dans ce cycle (un portail
        # qui reviendrait à chaque cycle ferait sinon tout renvoyer sans fin). Le cycle d'après l'intervalle rattrape.
        if not p.recul_a_examiner:
            p.recul_a_examiner = True
            db.commit()
        raise PortailAExaminer("Portail revenu en arrière plusieurs fois de suite : rattrapage au plus toutes les "
                               "5 minutes, portail à examiner (Administration > Portails).")
    commun = _point_commun(db, p, http, sni, min(tete, reference))
    copie = _derniere_copiee(db, p)
    # Copie du journal en retard sur la référence, ou retour en arrière répété : les changements de secret ne sont
    # pas tous connus, tous les comptes du client sont remis à zéro.
    inconnu = repete or copie is None or copie[0] < reference
    ids = _comptes_touches(db, p, None if inconnu else commun)
    touches = []
    for u in projection.comptes_du_client(db, tenant.id):
        if u.id not in ids:
            continue
        remettre_a_zero(u)
        touches.append({"id": u.id, "username": u.username})
    if commun is None:
        base_seq, base_hash, limite = 0, None, ""
    else:
        base_seq, base_hash = commun, (_sceau_copie(db, p, commun) if commun else None)
        c = db.get(AuditPortail, (p.tenant_id, p.generation, commun)) if commun else None
        limite = c.ts if c is not None and not inconnu else ""
    _tout_renvoyer(db, p)
    installation = p.generation or 1
    p.generation = installation + 1
    p.audit_base_seq, p.audit_base_hash = base_seq, base_hash
    p.recul_at = utcnow()
    _ajouter_a_reactiver(p, touches, limite)
    if repete:
        p.recul_a_examiner = True
    audit.record(db, "keryx", "portail.recul_repete" if repete else "portail.recul", "tenant", None, p.tenant_id,
                 {"tete_portail": tete, "reference": reference, "point_commun": commun, "installation": installation,
                  "comptes_a_reactiver": [x["username"] for x in touches]})
    db.commit()
    log.warning("Portail %s revenu en arrière (journal : tête %d, référence %d, point commun %s) : tout lui est renvoyé, "
                "%d compte(s) à réactiver.", tenant.key, tete, reference, commun, len(touches))
    return {"tete_portail": tete, "point_commun": commun, "a_examiner": repete,
            "comptes_a_reactiver": sorted(x["username"] for x in touches)}


def _ajouter_a_reactiver(p: Portail, comptes: list[dict], limite: str) -> None:
    """Complète la liste des comptes à réactiver (un compte pas encore réactivé y reste) ; garde la date limite la plus
    ancienne des saisies refusées (vide : toutes)."""
    liste = {x["id"]: x for x in (p.recul_comptes or []) if isinstance(x, dict) and x.get("id")}
    for x in comptes:
        liste[x["id"]] = x
    p.recul_comptes = sorted(liste.values(), key=lambda x: x.get("username") or "")
    if p.recul_limite is None or limite == "" or p.recul_limite == "":
        p.recul_limite = "" if (limite == "" or p.recul_limite == "") else limite
    else:
        p.recul_limite = min(p.recul_limite, limite)


def remettre_a_zero(u: User) -> None:
    """Compte client à réactiver : nouvelle génération d'activation (le portail efface mot de passe, second facteur,
    codes de secours, clés WebAuthn et sessions), code d'activation en cours annulé."""
    u.activation_gen = (u.activation_gen or 0) + 1
    u.password_hash = projection.INUTILISABLE
    u.totp_secret, u.recovery_codes, u.last_totp_step, u.enrolled = "", [], None, False
    u.enroll_code_hash = u.enroll_code_expires = None


def comptes_a_reactiver(db: DbSession, p: Portail) -> list[dict]:
    """Comptes à réactiver d'un portail, encore actifs et encore rattachés à son client."""
    vivants = {u.id for u in projection.comptes_du_client(db, p.tenant_id) if u.active}
    return [x for x in (p.recul_comptes or []) if isinstance(x, dict) and x.get("id") in vivants]


def _tout_renvoyer(db: DbSession, p: Portail) -> None:
    """Le prochain cycle, complet, renvoie toute la projection du client, contenu des pièces et retraits compris. Les
    numéros de version sont gardés, seules les empreintes et la marque « retiré » sont oubliées : tout repart avec un
    numéro supérieur, qu'un portail neuf ou revenu en arrière accepte. Effacer les versions ferait repartir les numéros
    de 1 : un portail en place ignorerait alors tout envoi, désactivation d'un compte et retraits compris, et la console
    le croirait à jour. Oublier la marque « retiré » fait renvoyer le retrait de ce qui a quitté la projection (compte
    rattaché à un autre client, commentaire rendu interne…) : un portail revenu en arrière l'aurait encore."""
    db.execute(update(SyncVersion).where(SyncVersion.tenant_id == p.tenant_id)
               .values(empreinte=None, contenu=None, supprime=False))
    p.reconcilie_at = None
    p.tete_vue_seq = p.tete_vue_hash = None


# ---------------------------------------------------------------------------------------------- cycle
def ouvrir_tls(settings, p) -> httpx.Client:
    """Client HTTP de la console vers un portail : TLS mutuel, nom du certificat attendu = clé du client."""
    if not (settings.sync_ca and settings.sync_cert and settings.sync_key):
        raise RuntimeError("Certificats de synchronisation absents (KERYX_SYNC_CA, KERYX_SYNC_CERT, KERYX_SYNC_KEY).")
    ctx = pki.contexte_console(settings.sync_ca, settings.sync_cert, settings.sync_key)
    # Sortie commune (ADR-0042) : ni mandataire d'environnement, ni redirection suivie.
    return sortie_http.client_httpx(delai_s=60, contexte=ctx, base_url=p.url)


def synchroniser(app, SessionLocal, settings, box, portail_id: str,
                 ouvrir: Callable | None = None, complet: bool | None = None) -> dict:
    """Un cycle complet pour un portail. Toute erreur de l'échange (réseau, réponse de forme inattendue, donnée que la
    base refuse) est notée sur ce portail, jamais propagée : un portail défectueux ou compromis n'arrête ni la
    synchronisation des autres clients ni la libération de leurs notifications."""
    ouvrir = ouvrir or (lambda sp: ouvrir_tls(settings, sp))
    db = portee.session_systeme(SessionLocal, "synchronisation des portails")
    try:
        p = db.get(Portail, portail_id)
        tenant = db.get(Tenant, p.tenant_id)
        sni = {"sni_hostname": pki.nom_portail(tenant.key)}
        if complet is None:
            complet = p.reconcilie_at is None or as_utc(p.reconcilie_at) < utcnow() - RECONCILIATION
        cle, url = tenant.key, p.url
    finally:
        db.close()
    resultat: dict = {"ok": False}
    try:
        with ouvrir(SimpleP(portail_id, url, cle)) as http:
            etat = http.get("/sync/v1/etat", extensions=sni)
            etat.raise_for_status()
            corps_etat = _objet_json(etat, "état")
            if corps_etat.get("client") != cle:
                raise ValueError("Le portail ne sert pas le client attendu.")
            recul = detecter_recul(SessionLocal, http, sni, portail_id, corps_etat.get("audit"))
            if recul:
                complet = True
                resultat["recul"] = recul
            accuses = rapatrier_saisies(app, SessionLocal, settings, http, sni, _tenant_id(SessionLocal, portail_id))
            resultat.update(pousser(SessionLocal, settings, http, sni, portail_id, accuses, complet))
            resultat["saisies"] = len(accuses)
            resultat["audit"] = rapatrier_audit(SessionLocal, box, http, sni, portail_id)
        resultat["ok"] = True
    except Exception as exc:
        resultat["erreur"] = motif_erreur(exc)
        log.warning("Synchronisation du portail %s : %s (%s)", cle, resultat["erreur"], type(exc).__name__)
        if not isinstance(exc, (httpx.HTTPError, OSError, ValueError, RuntimeError, KeyError)):
            log.warning("Synchronisation du portail %s : détail de l'erreur", cle, exc_info=exc)
    _noter_essai(SessionLocal, portail_id, resultat)
    liberer_notifications(SessionLocal, settings, resultat.get("tickets_recus"))
    return resultat


def motif_erreur(exc: Exception) -> str:
    """Motif d'échec montré à l'Admin : une catégorie, jamais le texte d'une exception (journal de la console seulement)."""
    import ssl
    if isinstance(exc, httpx.HTTPStatusError):
        return f"Le portail a répondu {exc.response.status_code}."
    if isinstance(exc, ssl.SSLError) or "SSL" in type(exc).__name__ or "certificate" in str(exc).lower():
        return "Connexion TLS refusée : certificat du portail ou de la console non reconnu."
    if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout, ConnectionError)):
        return "Portail injoignable (ConnectError)."
    if isinstance(exc, httpx.TimeoutException):
        return "Portail trop lent à répondre (délai dépassé)."
    if isinstance(exc, PortailAExaminer):
        return str(exc)
    if isinstance(exc, ArchiveIllisible):
        return ("Dépôt isolé illisible : password de quarantaine différent entre la console et le portail, "
                "ou archive altérée.")
    if isinstance(exc, RuntimeError):
        return "Certificats de synchronisation absents ou illisibles dans la console."
    if isinstance(exc, (ValueError, KeyError, TypeError, AttributeError)):
        return "Réponse inattendue du portail (client servi, format)."
    return "Échange avec le portail interrompu."


class SimpleP:
    """Ce dont l'ouverture d'une connexion a besoin, sans objet lié à une session."""

    def __init__(self, id_: str, url: str, cle: str):
        self.id, self.url, self.cle = id_, url, cle


def _tenant_id(SessionLocal, portail_id: str) -> str:
    db = portee.session_systeme(SessionLocal, "synchronisation des portails")
    try:
        return db.get(Portail, portail_id).tenant_id
    finally:
        db.close()


def _noter_essai(SessionLocal, portail_id: str, resultat: dict) -> None:
    """Disponibilité du portail vue par la console (IV.5.1.e, g) : essais et réussites, heure par heure."""
    db = portee.session_systeme(SessionLocal, "synchronisation des portails")
    try:
        p = db.get(Portail, portail_id)
        now = utcnow()
        heure = now.replace(minute=0, second=0, microsecond=0)
        m = db.get(PortailMesure, (p.tenant_id, heure))
        if m is None:
            m = PortailMesure(tenant_id=p.tenant_id, heure=heure, essais=0, reussites=0)
            db.add(m)
        m.essais += 1
        if resultat["ok"]:
            m.reussites += 1
            p.dernier_succes_at, p.derniere_erreur = now, None
        else:
            if p.derniere_erreur is None:
                audit.record(db, "keryx", "portail.injoignable", "tenant", None, p.tenant_id,
                             {"erreur": resultat.get("erreur", "")[:200]})
            p.dernier_echec_at, p.derniere_erreur = now, resultat.get("erreur", "")[:300]
        db.commit()
    finally:
        db.close()


def nettoyer_file(SessionLocal) -> None:
    """Retire de la file ce que tous les portails actifs ont vu, passé la fenêtre de relecture. La dernière ligne vue reste : SQLite réutiliserait
    sinon les numéros d'une table vidée, et une ligne neuve passerait sous le curseur d'un portail sans être envoyée."""
    db = portee.session_systeme(SessionLocal, "synchronisation des portails")
    try:
        curseurs = db.scalars(select(Portail.file_curseur).where(Portail.actif.is_(True))).all()
        bas = min((c or 0) for c in curseurs) if curseurs else db.scalar(select(func.max(SyncFile.id))) or 0
        # Les lignes récentes restent : une ligne validée en retard, de numéro inférieur au curseur, doit encore
        # être lue par chaque portail (FENETRE_FILE).
        db.execute(delete(SyncFile).where(SyncFile.id < bas, SyncFile.created_at < utcnow() - FENETRE_FILE))
        # Report d'une saisie que le portail ne présente plus (portail réinstallé, client détruit).
        db.execute(delete(RepereInstance).where(RepereInstance.usage == "saisie_reportee",
                                                RepereInstance.created_at < utcnow() - max(REPORT_MAX, timedelta(hours=1)) * 30))
        db.commit()
    finally:
        db.close()


def demarrer(app, SessionLocal, settings, box) -> threading.Event:
    """Console : surveille les changements de la projection des clients (file d'envoi tenue dans chaque transaction)
    et renvoie l'événement qui réveille la tâche de synchronisation. La tâche elle-même est déclarée dans le registre
    (keryx/taches.py, « synchro-portails ») : au plus tard toutes les `sync_interval_s` secondes (5 à 300), aussitôt
    après un changement. Aucun fil n'est démarré ici."""
    reveil = threading.Event()
    surveiller(SessionLocal, reveil)
    return reveil


def cycle(app, SessionLocal, settings, box, arret: threading.Event | None = None) -> int:
    """Un passage de la tâche de synchronisation : chaque portail actif, puis le nettoyage de la file d'envoi.
    L'arrêt du processus est vu entre deux portails. Renvoie le nombre de portails synchronisés. Chaque portail est
    traité à part : une erreur que synchroniser() n'aurait pas rattrapée est notée sur ce portail, les portails suivants
    sont traités, et les notifications retenues depuis plus de deux minutes partent quand même."""
    db = portee.session_systeme(SessionLocal, "synchronisation des portails")
    try:
        ids = db.scalars(select(Portail.id).where(Portail.actif.is_(True))).all()
    finally:
        db.close()
    faits, imprevu = 0, False
    for pid in ids:
        if arret is not None and arret.is_set():
            return faits
        try:
            synchroniser(app, SessionLocal, settings, box, pid)
        except Exception:
            imprevu = True
            log.exception("Synchronisation du portail %s : erreur imprévue, les autres portails continuent.", pid)
            try:
                _noter_essai(SessionLocal, pid, {"ok": False, "erreur": "Échange avec le portail interrompu."})
            except Exception:
                log.exception("Synchronisation du portail %s : échec non noté.", pid)
        faits += 1
    if imprevu:
        try:
            liberer_notifications(SessionLocal, settings, None)
        except Exception:
            log.exception("Libération des notifications retenues pour les portails.")
    nettoyer_file(SessionLocal)
    return faits


def tete_file(SessionLocal) -> int:
    """Plus grand numéro de la file d'envoi : il change dès qu'une transaction, de ce processus ou d'un autre, touche
    la projection d'un client. Sonde de la tâche de synchronisation quand elle tourne dans le worker."""
    db = portee.session_systeme(SessionLocal, "tête de la file d'envoi des portails")
    try:
        tete = db.scalar(select(func.max(SyncFile.id))) or 0
        db.rollback()
        return tete
    finally:
        db.close()


def reinitialiser(db: DbSession, p: Portail) -> list[str]:
    """Reprise d'un portail réinstallé sur une base neuve (perte de la machine, restauration impossible) : la console
    oublie ce qu'elle avait envoyé à ce client, et le prochain cycle, complet, renvoie toute sa projection, contenu des
    pièces compris. Le journal copié de l'installation précédente reste dans la console ; celui de la nouvelle est
    copié à part (numéro d'installation suivant), sa chaîne repartant de zéro. Les secrets des comptes du client
    n'existaient que sur l'ancien portail : rend les comptes à réactiver (nouveau code d'activation).
    [PDIS IV.3.6, IV.3.13.c ; ADR-0037]"""
    tenant = db.get(Tenant, p.tenant_id)
    _tout_renvoyer(db, p)
    p.generation = (p.generation or 1) + 1
    p.audit_base_seq, p.audit_base_hash = 0, None          # base neuve : sa chaîne repart de zéro
    p.audit_rompu_seq = None
    p.derniere_erreur = None
    p.recul_at, p.recul_a_examiner = None, False
    comptes = list(projection.comptes_du_client(db, tenant.id))
    for u in comptes:
        # Nouvelle génération d'activation pour tous : sur un portail neuf, il n'y a rien à effacer ; sur un portail
        # restauré ou en place, ses secrets anciens cessent de valoir. Le code d'activation déjà utilisé sur l'ancien
        # portail n'y était effacé que localement : renvoyé, il redeviendrait valable. Un nouveau code est à demander
        # (IV.3.13.c) ; d'ici là, les saisies de ces comptes sont refusées.
        remettre_a_zero(u)
    actifs = sorted((u for u in comptes if u.active), key=lambda u: u.username)
    p.recul_comptes, p.recul_limite = [], None
    _ajouter_a_reactiver(p, [{"id": u.id, "username": u.username} for u in actifs], "")
    return [u.username for u in actifs]


def etat_portail(db: DbSession, p: Portail) -> dict:
    """État d'un portail pour l'Admin : dernier échange réussi, retard, file d'envoi, audit."""
    tenant = db.get(Tenant, p.tenant_id)
    en_file = db.scalar(select(func.count()).select_from(SyncFile).where(SyncFile.id > (p.file_curseur or 0))) or 0
    retard = None
    if p.dernier_succes_at:
        retard = int((utcnow() - as_utc(p.dernier_succes_at)).total_seconds())
    with portee.systeme(db, "état d'un portail : décompte des notifications en attente"):
        attente = db.scalar(select(func.count()).select_from(Notification).where(
            Notification.tenant_id == p.tenant_id, Notification.status == "attente_portail")) or 0
    return {"client": tenant.key, "nom": tenant.name, "url": p.url, "actif": p.actif,
            "nom_certificat": pki.nom_portail(tenant.key), "dernier_succes_at": rfc3339(p.dernier_succes_at),
            "dernier_echec_at": rfc3339(p.dernier_echec_at), "derniere_erreur": p.derniere_erreur,
            "retard_s": retard, "en_file": en_file, "notifications_en_attente": attente,
            "reconcilie_at": rfc3339(p.reconcilie_at), "cle_audit": bool(p.cle_audit),
            "audit_rompu_seq": p.audit_rompu_seq, "generation": p.generation, "created_at": rfc3339(p.created_at),
            "recul_at": rfc3339(p.recul_at), "recul_a_examiner": bool(p.recul_a_examiner),
            "comptes_a_reactiver": [x.get("username") for x in comptes_a_reactiver(db, p)]}


def compte_reactive(db: DbSession, u: User) -> None:
    """Nouveau code d'activation délivré à un compte client : il sort de la liste des comptes à réactiver de son
    portail (et ses saisies ne sont plus refusées)."""
    for p in db.scalars(select(Portail).where(Portail.tenant_id.in_([t.id for t in u.tenants]))):
        reste = [x for x in (p.recul_comptes or []) if isinstance(x, dict) and x.get("id") != u.id]
        if reste != (p.recul_comptes or []):
            p.recul_comptes = reste


def _apres(date: str | None, limite: str | None) -> bool:
    """La saisie est postérieure au point commun (limite vide : point commun inconnu, toute saisie l'est)."""
    if not limite:
        return True
    try:
        return datetime.fromisoformat(str(date).replace("Z", "+00:00")) > datetime.fromisoformat(limite.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return True


def _a_refuser(db: DbSession, tenant_id: str) -> tuple[set[str], str | None]:
    """Comptes remis à zéro après un retour en arrière du portail et date du point commun : leurs saisies faites
    depuis ont été faites avec un ancien secret, elles ne sont pas rejouées."""
    p = db.scalars(select(Portail).where(Portail.tenant_id == tenant_id)).first()
    if p is None or p.recul_limite is None:
        return set(), None
    return {x.get("id") for x in (p.recul_comptes or []) if isinstance(x, dict)}, p.recul_limite


def disponibilite(db: DbSession, tenant_id: str, debut: datetime, fin: datetime) -> dict:
    """Disponibilité du portail vue par la console sur la période : part des cycles de synchronisation réussis."""
    rows = db.scalars(select(PortailMesure).where(PortailMesure.tenant_id == tenant_id, PortailMesure.heure >= debut,
                                                  PortailMesure.heure < fin)).all()
    essais, reussites = sum(m.essais for m in rows), sum(m.reussites for m in rows)
    return {"essais": essais, "reussites": reussites,
            "pourcent": round(100 * reussites / essais, 2) if essais else None,
            "heures_sans_reussite": sum(1 for m in rows if m.essais and not m.reussites)}


__all__ = ["demarrer", "disponibilite", "etat_portail", "liberer_notifications", "portail_actif", "reinitialiser", "rejouer",
           "surveiller", "synchroniser", "rfc3339"]
