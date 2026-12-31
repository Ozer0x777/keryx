"""Conformité avancée : mode crise, visionneuse d'audit, référentiel MITRE (STIX), rétention.

[PRIS VI.5.5.1 registre de crise ; PDIS IV.3.9.c journalisation, IV.2.2.w rétention ; ISO/IEC 27002 8.15 ;
MITRE ATT&CK STIX 2.1.] L'Admin consulte le journal mais ne voit jamais le contenu des tickets : les détails des
entrées qui touchent à un ticket, une pièce, un rapport ou un modèle lui sont masqués.
"""
from __future__ import annotations

import json
from datetime import date, datetime, time, timedelta, timezone

from fastapi import Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import false, func, select
from sqlalchemy.orm import Session as DbSession

from . import audit, mitre_stix, portee, retention
from .ids import rfc3339, utcnow
from .models import CRISIS_KINDS, AuditEntry, CrisisEntry, MitreMapping, MitreTechnique, SystemSetting, Tenant, Ticket, User

MAX_STIX_BYTES = 80 * 1024 * 1024
# Actions dont les détails touchent au contenu d'un ticket : masqués à l'Admin. « antivirus. » porte le nom et
# l'empreinte d'une pièce, « analyse_llm. » ce que l'analyse automatique a relevé, « portail.saisie » une saisie du client,
# « reglage. » le motif d'un réglage de règle et les tickets cités en preuve (ADR-0040), « rafale. » une règle et un ticket,
# « alerte. » la machine et la règle d'une alerte attribuée (ADR-0056).
CONTENT_ACTIONS = ("ticket.", "attachment.", "report.", "registry.", "template.", "antivirus.", "analyse_llm.",
                   "portail.saisie", "reglage.", "rafale.", "alerte.")


class CrisisToggleIn(BaseModel):
    active: bool
    reason: str = Field(min_length=3, max_length=500)


class CrisisEntryIn(BaseModel):
    kind: str
    body: str = Field(min_length=1, max_length=5000)
    owner: str | None = Field(default=None, max_length=120)
    due_at: datetime | None = None
    parent_id: str | None = Field(default=None, max_length=36)
    decision_id: str | None = Field(default=None, max_length=36)
    entite: str | None = Field(default=None, max_length=200)
    risque: str | None = Field(default=None, max_length=5000)


class CrisisPatchIn(BaseModel):
    done: bool | None = None
    valide_par: str | None = Field(default=None, max_length=200)


class RetentionIn(BaseModel):
    dry_run: bool = True


class RetentionDefaultIn(BaseModel):
    months: int | None = Field(default=None, ge=6, le=120)   # None = revenir à la valeur par défaut (minimum de 6 mois)


def register(app, ctx) -> None:
    get_db, current_user, require_role, commit = ctx.get_db, ctx.current_user, ctx.require_role, ctx.commit
    load_ticket, event, settings = ctx.load_ticket, ctx.event, ctx.settings

    def staff(user: User) -> None:
        require_role(user, "analyst", "manager")

    # ---------------------------------------------------------------- mode crise
    def entry_view(e: CrisisEntry) -> dict:
        return {"id": e.id, "kind": e.kind, "body": e.body, "owner": e.owner, "due_at": rfc3339(e.due_at),
                "done": e.done, "created_by": e.created_by, "created_at": rfc3339(e.created_at),
                "parent_id": e.parent_id, "decision_id": e.decision_id, "entite": e.entite, "risque": e.risque,
                "valide_par": e.valide_par, "valide_le": rfc3339(e.valide_le)}

    def crisis_view(db: DbSession, t: Ticket) -> dict:
        rows = db.scalars(select(CrisisEntry).where(CrisisEntry.ticket_id == t.id).order_by(CrisisEntry.created_at)).all()
        return {"active": t.crisis, "started_at": rfc3339(t.crisis_started_at), "items": [entry_view(e) for e in rows]}

    @app.get("/api/v1/tickets/{ref}/crisis")
    def crisis_get(ref: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        staff(user)
        t = load_ticket(db, user, ref)
        out = crisis_view(db, t)
        if t.crisis or out["items"]:
            # Lecture du registre de crise (décisions, plan d'action) : tracée dès qu'il y a un registre à lire. Hors
            # crise et sans entrée, la réponse est vide et l'affichage du ticket est déjà tracé par « ticket.read ».
            audit.record(db, user.username, "ticket.crisis_read", "ticket", t.ref, t.tenant_id, {"count": len(out["items"])})
            commit(db)
        return out

    @app.post("/api/v1/tickets/{ref}/crisis")
    def crisis_toggle(ref: str, body: CrisisToggleIn, user: User = Depends(current_user),
                      db: DbSession = Depends(get_db)):
        """Ouverture par un analyste ou un manager ; clôture de la crise par un manager seulement."""
        staff(user)
        t = load_ticket(db, user, ref)
        if body.active == t.crisis:
            raise HTTPException(409, "La crise est déjà dans cet état.")
        if body.active:
            ctx.require_open(t)
            t.crisis, t.crisis_started_at = True, utcnow()
        else:
            require_role(user, "manager")
            t.crisis = False
        t.updated_at = utcnow()
        event(db, t, user, "crise_ouverte" if body.active else "crise_close", {"motif": body.reason})
        commit(db)
        return crisis_view(db, t)

    @app.post("/api/v1/tickets/{ref}/crisis/entries", status_code=201)
    def crisis_add(ref: str, body: CrisisEntryIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        staff(user)
        t = load_ticket(db, user, ref)
        ctx.require_open(t)
        if not t.crisis:
            raise HTTPException(409, "Le mode crise n'est pas actif sur ce ticket.")
        if body.kind not in CRISIS_KINDS:
            raise HTTPException(422, f"Type attendu parmi : {', '.join(CRISIS_KINDS)}.")
        due = ctx.input_date(body.due_at, "Échéance", future_days=3660)
        # Rattachements (PRIS VI.5.5.1.e, j) : une action à son objectif stratégique et à l'arbitrage qui l'a permise.
        for champ, attendu in (("parent_id", "objectif"), ("decision_id", "decision")):
            ident = getattr(body, champ)
            if ident:
                cible = db.get(CrisisEntry, ident[:36])
                if cible is None or cible.ticket_id != t.id or cible.kind != attendu:
                    raise HTTPException(422, f"{champ} : entrée « {attendu} » de ce ticket attendue.")
        e = CrisisEntry(ticket_id=t.id, tenant_id=t.tenant_id, kind=body.kind, body=body.body.strip(),
                        owner=body.owner, due_at=due, created_by=user.username, parent_id=body.parent_id,
                        decision_id=body.decision_id, entite=(body.entite or "").strip() or None,
                        risque=(body.risque or "").strip() or None)
        db.add(e)
        db.flush()
        event(db, t, user, "crise_" + body.kind, {"id": e.id})
        commit(db)
        return crisis_view(db, t)

    @app.patch("/api/v1/tickets/{ref}/crisis/entries/{entry_id}")
    def crisis_patch(ref: str, entry_id: str, body: CrisisPatchIn, user: User = Depends(current_user),
                     db: DbSession = Depends(get_db)):
        staff(user)
        t = load_ticket(db, user, ref)
        ctx.require_open(t)
        e = db.get(CrisisEntry, entry_id[:36])
        if e is None or e.ticket_id != t.id:
            raise HTTPException(404, "Entrée introuvable.")
        if body.valide_par is not None:
            # Validation itérative du plan d'action par la cellule de crise stratégique (PRIS VI.5.5.1.e).
            if e.kind not in ("objectif", "action"):
                raise HTTPException(422, "Seuls les objectifs et les actions du plan d'action se valident.")
            e.valide_par, e.valide_le = body.valide_par.strip() or None, utcnow() if body.valide_par.strip() else None
            event(db, t, user, "crise_validation", {"id": e.id, "valide_par": e.valide_par})
        if body.done is not None:
            if e.kind not in ("action", "objectif", "critere_sortie"):
                raise HTTPException(422, "Seuls les objectifs, les actions et les critères de sortie se cochent.")
            e.done = body.done
            nom = {"critere_sortie": "crise_critere_atteint" if body.done else "crise_critere_non_atteint"}.get(
                e.kind, "crise_action_faite" if body.done else "crise_action_rouverte")
            event(db, t, user, nom, {"id": e.id})
        commit(db)
        return crisis_view(db, t)

    # ---------------------------------------------------------------- visionneuse d'audit
    @app.get("/api/v1/audit/entries")
    def audit_entries(actor: str | None = Query(default=None, max_length=120),
                      action: str | None = Query(default=None, max_length=64),
                      object_id: str | None = Query(default=None, max_length=64),
                      client: str | None = Query(default=None, max_length=16),
                      start: date | None = Query(default=None, alias="from"), to: date | None = None,
                      before_seq: int | None = None, limit: int = 100,
                      user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Journal d'audit consultable : Admin (détails masqués pour tout ce qui touche au contenu) et Manager
        (entrées de ses clients uniquement)."""
        require_role(user, "admin", "manager")
        limit = max(1, min(limit, 200))
        q = select(AuditEntry).order_by(AuditEntry.seq.desc())
        tenants = {t.id: t for t in db.scalars(select(Tenant))}
        if user.role == "manager":
            q = q.where(AuditEntry.tenant_id.in_([t.id for t in user.tenants]))
        if client:
            tid = next((i for i, t in tenants.items() if t.key == client.upper()), None)
            q = q.where(AuditEntry.tenant_id == tid) if tid else q.where(false())
        if actor:
            q = q.where(AuditEntry.actor == actor)
        if action:
            q = q.where(AuditEntry.action.like(action.replace("%", "").replace("_", r"\_") + "%", escape="\\"))
        if object_id:
            q = q.where(AuditEntry.object_id == object_id)
        # Les dates du journal sont du texte RFC 3339 avec millisecondes (figé dans le sceau) : les bornes doivent avoir
        # exactement le même format, sinon la comparaison de texte écarte ou garde à tort les entrées de minuit.
        if start:
            q = q.where(AuditEntry.ts >= rfc3339(datetime.combine(start, time.min, tzinfo=timezone.utc)))
        if to:
            try:
                end = to + timedelta(days=1)
            except OverflowError:
                raise HTTPException(422, "Date de fin hors limites.")
            q = q.where(AuditEntry.ts < rfc3339(datetime.combine(end, time.min, tzinfo=timezone.utc)))
        if before_seq:
            q = q.where(AuditEntry.seq < before_seq)
        rows = db.scalars(q.limit(limit + 1)).all()
        more = len(rows) > limit
        rows = rows[:limit]

        def view(e: AuditEntry) -> dict:
            masked = user.role == "admin" and e.action.startswith(CONTENT_ACTIONS)
            return {"seq": e.seq, "ts": e.ts, "actor": e.actor, "action": e.action, "object_type": e.object_type,
                    "object_id": e.object_id, "client": tenants[e.tenant_id].key if e.tenant_id in tenants else None,
                    "details": {"masque": True} if masked else e.details}

        out = {"items": [view(e) for e in rows], "next_before_seq": rows[-1].seq if more and rows else None}
        audit.record(db, user.username, "audit.view", None, None, None, {"count": len(rows)})
        commit(db)
        return out

    @app.get("/api/v1/audit/checkpoint")
    def audit_checkpoint(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Point de contrôle à archiver hors de Keryx : détecte la suppression des dernières entrées."""
        require_role(user, "admin")
        seq, seal = audit.head(db)
        audit.record(db, user.username, "audit.checkpoint", None, None, None, {"seq": seq})
        commit(db)
        return {"seq": seq, "seal": seal, "generated_at": rfc3339(utcnow()), "value": f"{seq}:{seal}"}

    # ---------------------------------------------------------------- référentiel MITRE (STIX 2.1)
    @app.post("/api/v1/mitre/import")
    def mitre_import(file: UploadFile = File(...), user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin", "manager")
        ctx.require_objets_communs(db, user, "Référentiel MITRE ATT&CK")
        data = file.file.read(MAX_STIX_BYTES + 1)
        if len(data) > MAX_STIX_BYTES:
            raise HTTPException(413, "Fichier STIX trop volumineux (80 Mo maximum).")
        try:
            added, updated = mitre_stix.import_bundle(db, json.loads(data))
        except (ValueError, RecursionError) as exc:
            db.rollback()
            raise HTTPException(422, str(exc))
        audit.record(db, user.username, "mitre.import", None, None, None, {"ajoutees": added, "mises_a_jour": updated})
        commit(db)
        return {"added": added, "updated": updated,
                "total": db.scalar(select(func.count()).select_from(MitreTechnique))}

    @app.get("/api/v1/mitre/techniques")
    def mitre_techniques(q: str = Query(default="", max_length=60), user: User = Depends(current_user),
                         db: DbSession = Depends(get_db)):
        staff_or_admin = user.role in ("admin", "manager", "analyst")
        if not staff_or_admin:
            raise HTTPException(403, "Action non autorisée pour ce rôle.")
        like = "%" + q.strip().replace("%", "").replace("_", r"\_") + "%"
        rows = db.scalars(select(MitreTechnique).where(MitreTechnique.technique_id.ilike(like, escape="\\")
                                                       | MitreTechnique.name.ilike(like, escape="\\"))
                          .order_by(MitreTechnique.technique_id).limit(50)).all()
        return {"items": [{"id": r.technique_id, "name": r.name, "tactics": r.tactics} for r in rows]}

    @app.get("/api/v1/mitre/suggestions")
    def mitre_suggestions(min_count: int = Query(default=3, ge=2, le=50), user: User = Depends(current_user),
                          db: DbSession = Depends(get_db)):
        """Corrections manuelles répétées : la même technique ajoutée à la main sur des tickets de la même règle est
        proposée comme nouvelle entrée de la table de correspondance (plan : enrichissement MITRE, niveau 3).
        L'Admin n'a pas accès au contenu des tickets : il ne reçoit que l'identifiant de règle, la technique (avec son nom
        et ses tactiques, tirés du référentiel public ATT&CK) et le compteur, jamais la description de la règle."""
        require_role(user, "admin", "manager")
        is_admin = user.role == "admin"
        tenant_ids = None if is_admin else [t.id for t in user.tenants]
        q = select(Ticket.rule_id, Ticket.rule_description, Ticket.mitre).where(Ticket.mitre_source == "manuel")
        if tenant_ids is not None:
            q = q.where(Ticket.tenant_id.in_(tenant_ids))
        counts: dict[tuple[str, str], int] = {}
        label: dict[str, str] = {}
        if is_admin:
            # L'Admin reçoit un décompte par règle sur tous les clients, sans contenu de ticket : hors de sa portée.
            with portee.systeme(db, "propositions MITRE : décompte par rule, pour l'Admin"):
                lignes = db.execute(q.limit(20000)).all()
        else:
            lignes = db.execute(q.limit(20000)).all()
        for rule_id, desc, mitre in lignes:
            label.setdefault(rule_id, desc)
            for m in mitre or []:
                counts[(rule_id, m["id"])] = counts.get((rule_id, m["id"]), 0) + 1
        mapped = {(m.rule_id, m.technique_id) for m in db.scalars(select(MitreMapping).where(MitreMapping.rule_id.is_not(None)))}
        names = {r.technique_id: r for r in db.scalars(select(MitreTechnique))}
        items = [{"rule_id": r, "rule_description": None if is_admin else label[r], "technique": t, "count": n,
                  "name": names[t].name if t in names else "", "tactics": names[t].tactics if t in names else []}
                 for (r, t), n in sorted(counts.items(), key=lambda kv: -kv[1]) if n >= min_count and (r, t) not in mapped]
        return {"items": items[:50], "min_count": min_count}

    # ---------------------------------------------------------------- rétention
    def _retention_setting(db: DbSession) -> dict:
        months, source = retention.default_months(db, settings)
        return {"months": months, "source": source, "minimum": 6, "maximum": 120}

    @app.get("/api/v1/admin/settings/retention", dependencies=[Depends(ctx.admin_guard)])
    def retention_setting(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        return _retention_setting(db)

    @app.put("/api/v1/admin/settings/retention", dependencies=[Depends(ctx.admin_guard)])
    def retention_setting_set(body: RetentionDefaultIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        before = _retention_setting(db)["months"]
        row = db.get(SystemSetting, retention.SETTING_KEY)
        if body.months is None:
            if row is not None:
                db.delete(row)
        elif row is None:
            db.add(SystemSetting(key=retention.SETTING_KEY, value={"months": body.months}, updated_by=user.username))
        else:
            row.value, row.updated_at, row.updated_by = {"months": body.months}, utcnow(), user.username
        db.flush()
        after = _retention_setting(db)
        audit.record(db, user.username, "settings.retention", "system", retention.SETTING_KEY, None,
                     {"mois": [before, after["months"]], "source": after["source"]})
        commit(db)
        return after

    @app.post("/api/v1/admin/retention", dependencies=[Depends(ctx.admin_guard)])
    def retention_run(body: RetentionIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "admin")
        with portee.systeme(db, "purge de rétention lancée par l'Admin", ecriture=True):
            report = retention.run(db, settings, utcnow(), actor=user.username, dry_run=body.dry_run)
        if not body.dry_run:
            commit(db)
        return {"dry_run": body.dry_run, "items": report, "total": sum(r["alerts"] for r in report)}
