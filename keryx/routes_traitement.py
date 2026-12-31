"""Traitement d'un ticket par l'équipe : qualification, statut, affectation, commentaires, description, synthèse,
techniques MITRE ATT&CK, export IODEF.

Chaque écriture charge le ticket sous verrou (load_ticket), vérifie le rôle et l'état du ticket, puis inscrit l'action
au registre du ticket et au journal d'audit (event). La file et la fiche sont dans keryx/routes_tickets.py.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
from datetime import datetime
from typing import Any

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from . import attachments as att
from . import audit, inbox, reglages
from .ids import rfc3339, utcnow
from .iodef import SEVERITE as IODEF_SEVERITE_MAP
from .iodef import STATUT as IODEF_STATUT_MAP
from .iodef import validate as iodef_validate
from .mitre import valid_technique
from .models import (
    A_APPROFONDIR, TLP, VERDICTS, Attachment, Comment, CustodyEvent, MitreTechnique, NIVEAUX_CLASSIFICATION, Tenant, Ticket, User,
    tlp_rang,
)
from .sanitize import clean_html
from .severity import DOMMAGES, IMPORTANCES, gravite, is_rex_required
from .workflow import TransitionError, _visible_text, check_transition, est_reouverture

log = logging.getLogger("keryx")

MAX_VERSION_CHARS = 20_000
# Adresse d'une pièce citée dans un contenu riche (image insérée depuis l'éditeur).
EMBEDDED_ATTACHMENT = re.compile(r"/api/v1/attachments/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/content")


class QualificationIn(BaseModel):
    verdict: str | None = None
    dommages: str | None = None
    importance: str | None = None
    impact: str | None = Field(default=None, max_length=5000)
    risque: str | None = Field(default=None, max_length=5000)
    tlp: str | None = None
    motif_tlp: str | None = Field(default=None, max_length=2000)   # TLP sous le plancher du client (manager, ADR-0033)
    niveau_classification: str | None = None                        # IGI 1300 / II 901 (PDIS IV.2.1.w)
    note: str | None = Field(default=None, max_length=2000)   # « à approfondir » : vérifié, et ce qui bloque (interne)
    from_proposal: bool = False   # dommages retenus depuis la proposition affichée (ADR-0028), tracé au registre


MIN_REASON = 10   # longueur minimale du motif d'un faux positif


class StatusIn(BaseModel):
    status: str
    reason: str | None = Field(default=None, max_length=1000)   # motif interne, exigé pour « faux_positif »


class CommentIn(BaseModel):
    body_html: str = Field(max_length=100_000)
    visible_client: bool = False


class BodyIn(BaseModel):
    body_html: str = Field(max_length=200_000)


class MitreIn(BaseModel):
    # Deux schémas portent ce nom (celui-ci et celui de keryx/routes_admin.py) : la description OpenAPI les distingue
    # par leur module. Le module d'origine est gardé pour que le nom publié (keryx__api__MitreIn) ne change pas.
    __module__ = "keryx.api"
    techniques: list[str] = Field(max_length=50)


class AssignIn(BaseModel):
    username: str | None = Field(default=None, max_length=120)


class SyntheseIn(BaseModel):
    compromission_initiale: datetime | None = None
    chronologie: str | None = Field(default=None, max_length=100_000)
    mode_operatoire: str | None = Field(default=None, max_length=100_000)
    perimetre: str | None = Field(default=None, max_length=100_000)
    rex_html: str | None = Field(default=None, max_length=100_000)


def register(app, ctx) -> None:
    get_db, current_user, commit = ctx.get_db, ctx.current_user, ctx.commit
    require_role, require_open, load_ticket = ctx.require_role, ctx.require_open, ctx.load_ticket
    event, saisie, input_date = ctx.event, ctx.saisie, ctx.input_date

    @app.post("/api/v1/tickets/{ref}/qualification")
    def qualify(ref: str, body: QualificationIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        t = load_ticket(db, user, ref)
        require_open(t)
        sent = body.model_fields_set  # mise à jour partielle : un champ absent n'efface rien
        if "verdict" in sent and body.verdict not in (*VERDICTS, A_APPROFONDIR):
            raise HTTPException(422, f"Verdict attendu parmi : {', '.join((*VERDICTS, A_APPROFONDIR))}.")
        approfondir, note = "verdict" in sent and body.verdict == A_APPROFONDIR, (body.note or "").strip()
        if approfondir and len(note) < MIN_REASON:
            raise HTTPException(422, f"Une note d'au moins {MIN_REASON} caractères est obligatoire : ce qui a été vérifié, ce qui bloque.")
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
        if "verdict" in sent and (approfondir or body.verdict != t.verdict) and t.status not in ("nouveau", "en_evaluation"):
            raise HTTPException(409, "Le verdict ne peut changer qu'en phase d'évaluation.")
        for f in ("verdict", "importance", "dommages", "impact", "risque", "tlp"):
            if f in sent:
                setattr(t, f, getattr(body, f))
        statut_avant = t.status
        if approfondir:
            # Personne n'a tranché (ADR-0055) : pas de verdict, le ticket reste ouvert et l'échéance de qualification court.
            t.verdict = None
            t.approfondir_at, t.approfondir_par, t.approfondir_note = t.approfondir_at or utcnow(), user.username, note
            t.status = "en_evaluation"
        elif "verdict" in sent:
            t.approfondir_at = t.approfondir_par = t.approfondir_note = None
        if t.dommages:  # toujours recalculée sur l'état complet
            t.gravite = gravite(t.dommages, t.importance, tenant.severity_grid)
        t.rex_required = bool(t.verdict and t.verdict != "faux_positif"
                              and is_rex_required(t.gravite or t.criticite_initiale))
        t.updated_at = utcnow()
        t.qualified_at = None if t.approfondir_at else t.updated_at
        details = {"verdict": A_APPROFONDIR if approfondir else t.verdict, "gravite": t.gravite, "dommages": t.dommages, "importance": t.importance,
                   "tlp": t.tlp, "niveau_classification": t.niveau_classification}
        if body.from_proposal and "dommages" in sent:
            details["source"] = "proposition"
        if approfondir:
            details["note"] = note
        event(db, t, user, "qualification", details)
        if t.status != statut_avant:
            event(db, t, user, "statut", {"from": statut_avant, "to": t.status}, visible_client=True)
        if sous_plancher:
            event(db, t, user, "tlp_sous_plancher", sous_plancher)
        commit(db)
        out = {"ref": t.ref, "verdict": t.verdict, "gravite": t.gravite, "rex_required": t.rex_required,
               "a_approfondir": t.approfondir_at is not None}
        if "verdict" in sent and not approfondir:
            # Seuil de faux positifs (ADR-0040, lot 4) : dans une seconde transaction, verrou du client d'abord (même
            # ordre que l'ingestion). Un échec ici n'annule pas la qualification, déjà enregistrée.
            try:
                out["reglages_ouverts"] = [r.ref for r in reglages.examiner_seuil(db, t.tenant_id, [t.rule_id])]
                commit(db)
            except Exception:
                db.rollback()
                log.exception("Threshold de false positives après qualification de %s", out["ref"])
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
            raise HTTPException(422, f"Un motif d'au moins {MIN_REASON} caractères est obligatoire pour clore en false positive.")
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
            t.compromission_initiale = input_date(body.compromission_initiale, "Date d'initial compromise")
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

    ctx.assign_ticket = assign_ticket        # repris par l'affectation en masse
