"""Analyse assistée par le modèle local : liste des analyses d'un ticket, relance, ajout de logs, évaluation (ADR-0039).

[Exigences : à vérifier, voir l'ADR-0039. PDIS IV.3.8.g cloisonnement : le ticket est chargé par load_ticket, donc par
client ; l'Admin n'a pas accès au contenu des tickets ; le client non plus.]
Réservé à l'analyste et au manager affectés au client du ticket. Absent d'un portail (hors liste des routes du portail).
Les évaluations (pouce, commentaire de retour) sont conservées : aucune route ni aucun code du modèle ne les relit.
Un ticket clos n'accepte plus ni logs, ni relance, ni évaluation, comme pour un commentaire ordinaire. Volume borné :
nombre et taille cumulée des logs par ticket, une évaluation et au plus un commentaire de retour par analyste et par
version d'analyse (un nouvel avis remplace le précédent).
"""
from __future__ import annotations

import html
from typing import Literal

from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from . import analyse_llm, portee
from .ids import rfc3339, utcnow
from .models import AnalyseLlm, Comment, EvaluationLlm, LogAnalyse, Ticket, User
from .sanitize import clean_html

UUID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
EVALUABLES = ("terminee", "attente_logs")
MAX_LOGS_PAR_TICKET = 20                    # nombre de dépôts de logs par ticket
MAX_OCTETS_LOGS_PAR_TICKET = 2_000_000      # taille cumulée des logs d'un ticket ; un dépôt reste borné par le réglage


class LogsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    nom: str = Field(default="logs", max_length=200)
    contenu: str = Field(min_length=1)


class EvaluationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: Literal[1, -1]
    commentaire: str | None = Field(default=None, max_length=5000)


def _texte_html(texte: str) -> str:
    return "<p>" + html.escape(texte.strip()).replace("\n", "<br>") + "</p>"


def register(app, ctx) -> None:
    get_db, current_user, commit, settings = ctx.get_db, ctx.current_user, ctx.commit, ctx.settings

    def actif() -> None:
        if not settings.llm_actif:
            raise HTTPException(409, "L'analyse par le modèle local n'est pas activée sur cette instance.")

    def vue(db: DbSession, a: AnalyseLlm, user: User, pouces: dict, miennes: dict) -> dict:
        return {"id": a.id, "version": a.version, "statut": a.statut, "demandee_par": a.demandee_par, "modele": a.modele,
                "created_at": rfc3339(a.created_at), "finished_at": rfc3339(a.finished_at) if a.finished_at else None,
                "duree_ms": a.duree_ms, "erreur": a.erreur, "demande_logs": a.demande_logs, "comment_id": a.comment_id,
                "ma_note": miennes.get(a.id), "pouces": pouces.get(a.id, {"haut": 0, "bas": 0})}

    @app.get("/api/v1/tickets/{ref}/analyses")
    def lister(ref: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        ctx.require_role(user, "analyst", "manager")
        t = ctx.load_ticket(db, user, ref)
        analyses = db.scalars(select(AnalyseLlm).where(AnalyseLlm.ticket_id == t.id)
                              .order_by(AnalyseLlm.version.desc())).all()
        ids = [a.id for a in analyses]
        pouces: dict = {}
        miennes: dict = {}
        if ids:
            for aid, note, n in db.execute(select(EvaluationLlm.analyse_id, EvaluationLlm.note, func.count())
                                           .where(EvaluationLlm.analyse_id.in_(ids))
                                           .group_by(EvaluationLlm.analyse_id, EvaluationLlm.note)).all():
                pouces.setdefault(aid, {"haut": 0, "bas": 0})["haut" if note > 0 else "bas"] = n
            miennes = dict(db.execute(select(EvaluationLlm.analyse_id, EvaluationLlm.note)
                                      .where(EvaluationLlm.analyse_id.in_(ids), EvaluationLlm.analyste_id == user.id)).all())
        logs = db.scalars(select(LogAnalyse).where(LogAnalyse.ticket_id == t.id).order_by(LogAnalyse.created_at)).all()
        auteurs = {u.id: u.display_name for u in db.scalars(select(User).where(User.id.in_({lg.auteur_id for lg in logs})))} \
            if logs else {}
        return {"actif": settings.llm_actif,
                "analyses": [vue(db, a, user, pouces, miennes) for a in analyses],
                "logs": [{"id": lg.id, "nom": lg.nom, "auteur": auteurs.get(lg.auteur_id, "?"), "octets": len(lg.contenu.encode("utf-8")),
                          "sha256": lg.sha256, "created_at": rfc3339(lg.created_at)} for lg in logs]}

    @app.post("/api/v1/tickets/{ref}/analyses", status_code=201)
    def relancer(ref: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        ctx.require_role(user, "analyst", "manager")
        actif()
        t = ctx.load_ticket(db, user, ref)
        ctx.require_open(t)
        a = analyse_llm.mettre_en_file(db, t, user.username)
        if a is None:
            raise HTTPException(409, "Une analyse est déjà en attente ou en cours pour ce ticket.")
        ctx.event(db, t, user, "analyse_llm_demandee", {"version": a.version})
        commit(db)
        return {"id": a.id, "version": a.version, "statut": a.statut}

    @app.post("/api/v1/tickets/{ref}/logs", status_code=201)
    def ajouter_logs(ref: str, body: LogsIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        ctx.require_role(user, "analyst", "manager")
        actif()
        t = ctx.load_ticket(db, user, ref)
        ctx.require_open(t)
        octets = len(body.contenu.encode("utf-8"))
        if octets > settings.llm_log_max_octets:
            raise HTTPException(413, f"Logs trop volumineux ({octets} octets, maximum {settings.llm_log_max_octets}) : "
                                     "n'ajouter que la période utile.")
        if not body.contenu.strip():
            raise HTTPException(422, "Logs vides.")
        deja = db.scalars(select(LogAnalyse.contenu).where(LogAnalyse.ticket_id == t.id)).all()
        if len(deja) >= MAX_LOGS_PAR_TICKET:
            raise HTTPException(409, f"Ce ticket a déjà {MAX_LOGS_PAR_TICKET} dépôts de logs, le maximum : joindre le "
                                     "reste en pièce (archive ZIP).")
        cumul = sum(len(c.encode("utf-8")) for c in deja)
        if cumul + octets > MAX_OCTETS_LOGS_PAR_TICKET:
            raise HTTPException(413, f"Logs trop volumineux pour ce ticket ({cumul} octets déjà ajoutés, maximum "
                                     f"{MAX_OCTETS_LOGS_PAR_TICKET} au total) : n'ajouter que la période utile, ou joindre "
                                     "le reste en pièce (archive ZIP).")
        lg = analyse_llm.ajouter_logs(db, t, user, body.nom, body.contenu)
        ctx.event(db, t, user, "logs_ajoutes", {"nom": lg.nom, "octets": octets, "sha256": lg.sha256})
        commit(db)
        return {"id": lg.id, "nom": lg.nom, "octets": octets, "sha256": lg.sha256}

    @app.post("/api/v1/analyses/{analyse_id}/evaluation")
    def evaluer(analyse_id: str, body: EvaluationIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        ctx.require_role(user, "analyst", "manager")
        # L'analyse est désignée par son seul identifiant : la référence de son ticket se lit hors de la portée du
        # compte, pour que le contrôle de client qui suit refuse et trace la tentative sur l'analyse d'un autre client
        # (« ticket.access_denied »). Rien d'autre n'est lu ainsi : l'analyse et le ticket se chargent après, bornés.
        with portee.systeme(db, "ticket d'une analyse désignée par son identifiant, contrôlé ensuite"):
            ref_ticket = db.scalar(select(Ticket.ref).join(AnalyseLlm, AnalyseLlm.ticket_id == Ticket.id)
                                   .where(AnalyseLlm.id == analyse_id[:36])) if len(analyse_id) <= 36 else None
        if ref_ticket is None:
            raise HTTPException(404, "Analyse introuvable.")
        try:
            t = ctx.load_ticket(db, user, ref_ticket)  # cloisonnement par client : 404 pour un autre client, 403 pour l'Admin
        except HTTPException as exc:
            if exc.status_code == 404:           # même réponse que pour une analyse inexistante : rien ne révèle
                raise HTTPException(404, "Analyse introuvable.") from None   # qu'elle existe chez un autre client
            raise
        a = db.get(AnalyseLlm, analyse_id[:36])
        if a is None:
            raise HTTPException(404, "Analyse introuvable.")
        ctx.require_open(t)                      # ticket clos : plus aucun écrit, comme pour un commentaire ordinaire
        if a.statut not in EVALUABLES:
            raise HTTPException(409, "Cette analyse n'a pas produit de résultat à évaluer.")
        texte = (body.commentaire or "").strip()
        if body.note < 0 and not texte:
            raise HTTPException(422, "Un avis défavorable demande un commentaire expliquant ce qui ne va pas.")
        # Une seule évaluation par analyste et par version, et au plus un commentaire de retour : un nouvel avis
        # remplace le précédent, texte compris. Répéter l'appel n'ajoute donc ni commentaire ni ligne.
        ev = db.scalars(select(EvaluationLlm).where(EvaluationLlm.analyse_id == a.id,
                                                    EvaluationLlm.analyste_id == user.id)).first()
        ancien = db.get(Comment, ev.comment_id) if ev is not None and ev.comment_id else None
        if ancien is not None and (ancien.ticket_id != t.id or ancien.source != analyse_llm.SOURCE_RETOUR):
            ancien = None
        if ev is not None and ev.note == body.note and not texte:
            return {"analyse_id": a.id, "note": ev.note, "comment_id": ancien.id if ancien else None}   # rien ne change
        comment_id = ancien.id if ancien else None
        if texte:
            avis = "favorable" if body.note > 0 else "défavorable"
            corps = clean_html(f"<p><strong>Retour sur l'analyse automatique n°{a.version}</strong> "
                               f"(avis {avis}) :</p>" + _texte_html(texte))
            if ancien is not None:
                ancien.body_html = corps
            else:
                c = Comment(ticket_id=t.id, author_id=user.id, visible_client=False, source=analyse_llm.SOURCE_RETOUR,
                            body_html=corps)
                db.add(c)
                db.flush()
                comment_id = c.id
        elif ancien is not None and ev.note != body.note:
            # Avis changé sans nouveau texte : l'en-tête du commentaire de retour suit, le texte reste.
            de, vers = ("(avis défavorable)", "(avis favorable)") if body.note > 0 else ("(avis favorable)", "(avis défavorable)")
            ancien.body_html = ancien.body_html.replace(de, vers, 1)
        if ev is None:
            db.add(EvaluationLlm(analyse_id=a.id, analyste_id=user.id, note=body.note, comment_id=comment_id))
        else:
            ev.note, ev.created_at, ev.comment_id = body.note, utcnow(), comment_id
        ctx.event(db, t, user, "analyse_llm_evaluee", {"version": a.version, "note": body.note,
                                                       "remplace": ev is not None, "commentaire": bool(texte)})
        commit(db)
        return {"analyse_id": a.id, "note": body.note, "comment_id": comment_id}
