"""Parc d'agents Wazuh (ADR-0030) : vue de l'équipe et du client, détail d'un agent, relevé manuel, export, ticket
« agent déconnecté » ouvert à la main. Lecture seule côté Wazuh.

Cloisonnement [PDIS IV.3.8.g] : chaque requête est bornée aux clients de l'utilisateur ; le client ne voit que son parc,
sans les informations internes (nœud du manager, tickets, erreurs techniques du relevé). L'Admin règle l'accès à l'API
(routes_admin) mais ne lit pas le parc.
"""
from __future__ import annotations

import csv
import io
import logging
import threading
from datetime import timedelta

from fastapi import Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from fastapi.responses import JSONResponse
from starlette.background import BackgroundTask
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from sqlalchemy.orm import object_session

from . import audit, portee
from . import wazuh_agents as wa
from . import wazuh_context as wz
from .db import serialize_writes, verrou_essaye, verrouiller_ligne
from .ids import as_utc, rfc3339, utcnow
from .ingest import AlertRejected, ingest_alert
from .models import Tenant, Ticket, User, WazuhAgent, WazuhAgentEvent
from .notify import immediat, send_pending
from .severity import IMPORTANCES

log = logging.getLogger("keryx.parc")
IMPORTANCES_MAX = 20000                  # fiches d'importance par client : autant que d'agents par relevé


class ImportanceIn(BaseModel):
    """Importance d'un équipement pour le client : standard, sensible ou vital ; null : la fiche ne dit plus rien."""
    importance: str | None = Field(default=None, max_length=16)

OPEN = ("nouveau", "en_evaluation", "en_reponse")
_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


VERROU_RELEVE = 0x6B7270      # classe des verrous consultatifs du relevé du parc (PostgreSQL)


def tenant_lock(tenant_id: str) -> threading.Lock:
    with _locks_guard:
        return _locks.setdefault(tenant_id, threading.Lock())


def api_config(settings, box, tenant: Tenant, db: DbSession) -> wa.ApiConfig:
    endpoint = wz.parse_indexer_url(tenant.wazuh_api_url, settings.wazuh_allow_loopback)
    # Groupes des autres clients du même manager : leurs agents sont écartés, même s'ils portent aussi le groupe de ce client.
    others = tuple(g for g, in db.execute(select(Tenant.wazuh_api_group).where(
        Tenant.id != tenant.id, Tenant.wazuh_api_url == tenant.wazuh_api_url, Tenant.wazuh_api_group.is_not(None))))
    return wa.ApiConfig(endpoint=endpoint,
                        username=box.decrypt(tenant.wazuh_api_user, f"wazuh_api_user:{tenant.id}"),
                        password=box.decrypt(tenant.wazuh_api_password, f"wazuh_api_password:{tenant.id}"),
                        tls_verify=tenant.wazuh_tls_verify, ca_pem=tenant.wazuh_ca_pem, group=tenant.wazuh_api_group,
                        allow_loopback=settings.wazuh_allow_loopback, excluded_groups=others)


def indexer_config(settings, box, tenant: Tenant, version: str | None = None) -> wz.IndexerConfig | None:
    if not wz.context_configured(tenant):
        return None
    session = object_session(tenant)
    if session is None or wz.source_conflict(session, tenant) is not None:
        log.warning("Parc d'agents : source Wazuh du client %s non distincte de celle d'un autre client, dernier "
                    "événement non lu", tenant.key)
        return None     # la carte « Silencieux » reste masquée plutôt que de mêler les événements de deux clients
    cfg = wz.IndexerConfig(endpoint=wz.parse_indexer_url(tenant.wazuh_indexer_url, settings.wazuh_allow_loopback),
                           username=box.decrypt(tenant.wazuh_indexer_user, f"wazuh_indexer_user:{tenant.id}"),
                           password=box.decrypt(tenant.wazuh_indexer_password, f"wazuh_indexer_password:{tenant.id}"),
                           tls_verify=tenant.wazuh_tls_verify, ca_pem=tenant.wazuh_ca_pem,
                           index_pattern=tenant.wazuh_index_pattern or wz.DEFAULT_INDEX_PATTERN,
                           time_field=wz.validate_time_field(settings.wazuh_time_field),
                           allow_loopback=settings.wazuh_allow_loopback, source=tenant.wazuh_indexer_source)
    # Client en Wazuh 5 : le dernier événement se lit dans wazuh-events-v5-*, avec les champs de Wazuh 5 (ADR-0047).
    # Une source que cette version ne sait pas borner lève ConfigError : le dernier événement n'est pas lu.
    return wz.pour_version(cfg, version or wz.version_wazuh(tenant), wz.EVENTS_PATTERN, wz.groupes_des_autres(session, tenant))


CONFLIT = ("Ce manager Wazuh sert déjà un autre client, sous une autre adresse : relevé arrêté pour ne pas mêler leurs "
           "endpoints. Un Admin doit saisir la même adresse d'API pour les deux, avec un groupe d'agents par client.")
CONFLIT_SEUL = ("Ce manager Wazuh a servi un autre client sous une autre adresse, et peut encore avoir ses agents : un Admin "
                "doit donner un groupe d'agents à ce client, ou le manager d'équipe déclarer ce manager Wazuh dédié (Politique).")
CHANGE = "Les réglages de l'API Wazuh ont changé pendant le relevé : réessayer."


def _arreter(db: DbSession, t: Tenant, motif: str) -> None:
    """Parc peut-être mêlé à celui d'un autre client : l'état courant est effacé, comme à un changement d'adresse."""
    wa.effacer_parc(db, t.id)
    t.wazuh_agents_polled_at, t.wazuh_events_ok, t.wazuh_agents_error = None, False, motif


def conflit_connu(db: DbSession, tenant: Tenant) -> str | None:
    """Motif d'arrêt tant que dure un conflit constaté. Les deux clients à la même adresse : levé, le groupe par client est
    alors imposé. Un groupe changé ne suffit pas, l'autre client lirait encore tout. Si l'autre client est parti (détruit,
    adresse retirée ou changée), ses agents sont peut-être toujours là : il faut un groupe, ou la déclaration « manager
    dédié » faite après le constat, qui l'a retirée."""
    if not tenant.wazuh_api_conflit:
        return None
    autre = db.get(Tenant, tenant.wazuh_api_conflit, populate_existing=True)
    if autre is not None and autre.wazuh_api_url == tenant.wazuh_api_url:
        tenant.wazuh_api_conflit = None
        return None
    motif = CONFLIT
    if autre is None or not autre.wazuh_api_url or not autre.wazuh_api_conflit:
        if tenant.wazuh_manager_dedie or (tenant.wazuh_api_group and tenant.wazuh_api_group != "default"):
            tenant.wazuh_api_conflit = None
            return None
        motif = CONFLIT_SEUL
    with portee.systeme(db, "même manager Wazuh sous deux adresses : parc effacé", ecriture=True):
        _arreter(db, tenant, motif)
    return motif


def constater_conflit(db: DbSession, tenant: Tenant, snap: wa.Snapshot) -> bool:
    """Même manager que d'autres clients, sous une autre adresse : tous les relevés s'arrêtent et les parcs sont effacés.
    Sans cela, un client sans groupe verrait les machines des autres [PDIS IV.3.8.g ; ADR-0056]. Verrou wa.VERROU_PARC tenu."""
    with portee.systeme(db, "même manager Wazuh sous deux adresses", ecriture=True):
        autres = wa.memes_managers(db, tenant, snap)
        if not autres:
            return False
        preuves = sorted(wa.empreintes(snap).union(*autres.values()))
        clients = [tenant, *(verrouiller_ligne(db, Tenant, i) for i in autres)]
        dedies = {t.id for t in clients if t.wazuh_manager_dedie}
        for t in clients:
            t.wazuh_api_conflit = clients[1].id if t is tenant else tenant.id
            t.wazuh_api_preuves = preuves
            t.wazuh_manager_dedie = False      # démenti par les faits
            _arreter(db, t, CONFLIT)
        db.flush()
        for t in clients:
            # Le nom de l'autre client n'est donné qu'à l'Admin (page Clients) : le journal d'un client ne le cite pas.
            audit.record(db, "keryx", "parc.conflit_manager", "tenant", t.key, t.id, {
                "motif": "meme_manager_autre_adresse", **({"declaration_dedie_retiree": True} if t.id in dedies else {})})
    log.warning("Parc Wazuh : même manager sous plusieurs adresses, relevés arrêtés pour %s", ", ".join(t.key for t in clients))
    return True


def refresh_tenant(db: DbSession, settings, box, tenant: Tenant) -> dict:
    """Un relevé complet pour un client : agents par l'API, dernier événement par l'indexeur s'il est relié.
    Un échec est enregistré sur le client (message lisible) et renvoyé ; il ne lève pas."""
    now = utcnow()
    if motif := conflit_connu(db, tenant):
        return {"erreur": motif}
    reglages = (tenant.wazuh_api_url, tenant.wazuh_api_group, tenant.wazuh_api_user)
    try:
        cfg = api_config(settings, box, tenant, db)
    except wz.ConfigError as exc:
        tenant.wazuh_agents_error = f"Tuning refusé : {exc}"[:300]
        return {"erreur": tenant.wazuh_agents_error}
    except Exception:  # noqa: BLE001 - clé maîtresse changée : compte indéchiffrable
        tenant.wazuh_agents_error = "Le compte de lecture de l'API Wazuh n'est plus lisible : un Admin doit le ressaisir."
        return {"erreur": tenant.wazuh_agents_error}
    try:
        snap = wa.fetch(cfg)
    except wa.ApiError as exc:
        tenant.wazuh_agents_error = exc.message[:300]
        if getattr(exc, "manager_version", None):
            # Version lue avant l'échec (un manager Wazuh 5 refuse encore la liste des agents telle que Keryx la demande).
            tenant.wazuh_manager_version = exc.manager_version
        log.warning("Parc Wazuh : relevé en échec pour %s (%s)", tenant.key, exc.reason)
        return {"erreur": tenant.wazuh_agents_error}
    except Exception:  # noqa: BLE001 - réponse que Keryx n'a pas prévue : l'échec doit se voir sur la page Endpoints
        log.exception("Parc Wazuh : relevé en échec pour %s", tenant.key)
        tenant.wazuh_agents_error = "Le relevé a échoué sur une réponse inattendue de l'API du manager Wazuh (détail au journal du serveur)."
        return {"erreur": tenant.wazuh_agents_error}
    events = None
    try:
        # La version vient d'être lue sur le manager : elle décide des index et des champs du dernier événement.
        lue = (wa.version_tuple(snap.manager_version) or (0,))[0]
        icfg = indexer_config(settings, box, tenant,
                              None if tenant.wazuh_version_forcee or not lue else "5" if lue >= 5 else "4")
        if icfg is not None:
            events = wa.last_events(icfg, [a["agent_id"] for a in snap.agents])
    except (wz.IndexerError, wz.ConfigError) as exc:
        log.warning("Parc Wazuh : dernier événement non lu pour %s (%s)", tenant.key, getattr(exc, "reason", exc))
    except Exception as exc:  # noqa: BLE001 - le parc reste utile sans le dernier événement
        log.warning("Parc Wazuh : dernier événement non lu pour %s (%s)", tenant.key, type(exc).__name__)
    # Après les échanges réseau, un relevé à la fois jusqu'à la validation : deux clients d'un même manager relevés ensemble
    # ne se verraient pas, et un conflit ou une adresse changés entre-temps seraient ignorés.
    serialize_writes(db, wa.VERROU_PARC)
    if verrouiller_ligne(db, Tenant, tenant.id) is None or reglages != (
            tenant.wazuh_api_url, tenant.wazuh_api_group, tenant.wazuh_api_user):
        return {"erreur": CHANGE}
    if motif := conflit_connu(db, tenant):
        return {"erreur": motif}
    if constater_conflit(db, tenant, snap):
        return {"erreur": CONFLIT}
    if snap.agents:
        tenant.wazuh_api_preuves = None      # le parc enregistré fait preuve à son tour ; un relevé vide ne prouve rien
    return wa.store(db, tenant, snap, events, now)


def poll_all(session_factory, settings, box) -> int:
    """Relevé de tous les clients configurés (tâche de fond). Renvoie le nombre de clients relevés."""
    done = 0
    with portee.session_systeme(session_factory, "relevé du parc d'agents") as db:
        ids = [t.id for t in db.scalars(select(Tenant).where(Tenant.wazuh_api_url.is_not(None)))]
    for tid in ids:
        lock = tenant_lock(tid)
        if not lock.acquire(blocking=False):
            continue
        try:
            with portee.session_systeme(session_factory, "relevé du parc d'agents") as db:
                t = db.get(Tenant, tid)
                if t is None or not wa.api_configured(t):
                    continue
                if not verrou_essaye(db, VERROU_RELEVE, tid):       # relevé demandé en ce moment sur une autre instance
                    continue
                refresh_tenant(db, settings, box, t)
                db.commit()
                done += 1
        except Exception:  # noqa: BLE001 - un client en échec n'arrête pas les autres
            log.exception("Parc Wazuh : relevé interrompu")
        finally:
            lock.release()
    return done


def events_known(tenant: Tenant) -> bool:
    """« Dernier événement » et « silencieux » n'ont de sens que si le dernier relevé a pu lire l'indexeur."""
    return bool(wz.context_configured(tenant) and tenant.wazuh_events_ok)


def register(app, ctx) -> None:
    get_db, current_user, commit, settings, box = ctx.get_db, ctx.current_user, ctx.commit, ctx.settings, ctx.box
    refresh_limiter = ctx.limiter("parc_refresh", 2, 60)

    def tenant_for(user: User, key: str | None) -> Tenant:
        if user.role == "admin":
            raise HTTPException(403, "Le rôle Admin règle l'accès à l'API Wazuh mais ne lit pas les endpoints des clients.")
        mine = sorted(user.tenants, key=lambda t: t.key)
        if not mine:
            raise HTTPException(404, "Aucun client.")
        if not key:
            return mine[0]
        for t in mine:
            if t.key == key.upper():
                return t
        raise HTTPException(404, "Client inconnu.")      # même réponse qu'un client inexistant : rien n'est révélé

    def team_only(user: User) -> None:
        ctx.require_role(user, "analyst", "manager")

    def importance_by_agent(db: DbSession, tenant: Tenant) -> dict[str, str]:
        """Importance constatée de chaque agent : celle de son ticket le plus récent. Celle réglée sur la fiche de
        l'agent (ADR-0047) prime, voir agent_view."""
        out = {}
        for agent_id, imp in db.execute(select(Ticket.agent_id, Ticket.importance).where(Ticket.tenant_id == tenant.id)
                                        .order_by(Ticket.created_at)).all():
            if agent_id:
                out[agent_id] = imp
        return out

    def open_tickets(db: DbSession, tenant: Tenant) -> dict[str, int]:
        return dict(db.execute(select(Ticket.agent_id, func.count()).where(Ticket.tenant_id == tenant.id,
                               Ticket.status.in_(OPEN)).group_by(Ticket.agent_id)).all())

    def agent_view(a: WazuhAgent, tenant: Tenant, now, team: bool, imp: dict, tickets: dict, events_known: bool) -> dict:
        out = {"id": a.agent_id, "name": a.name, "ip": a.ip,
               "os": " ".join(x for x in (a.os_name, a.os_version) if x) or None,
               "version": a.version, "status": a.status, "status_since": rfc3339(a.status_since),
               "last_keepalive": rfc3339(a.last_keepalive), "registered_at": rfc3339(a.registered_at),
               "last_event_at": rfc3339(a.last_event_at), "groups": a.groups or [],
               **wa.flags(a, tenant.wazuh_manager_version, now, events_known)}
        # Importance de l'équipement [PDIS IV.2.1.w ; ADR-0003, ADR-0047] : la fiche réglée dans Keryx, sinon celle
        # du dernier ticket de l'agent (label Wazuh 4.x ou valeur par défaut). La fiche est tenue par nom d'agent :
        # elle survit à un changement de manager, où les numéros d'agent sont redistribués.
        fiche = (tenant.importance_equipements or {}).get(a.name or "")
        out["importance"] = fiche if fiche in IMPORTANCES else imp.get(a.agent_id)
        out["importance_source"] = "fiche" if fiche in IMPORTANCES else ("ticket" if imp.get(a.agent_id) else None)
        if team:
            out.update({"node": a.node, "open_tickets": tickets.get(a.agent_id, 0)})
        return out

    # Cartes-filtres du parc (mêmes clés que l'écran) : compteurs sur tout le parc, liste filtrée côté serveur.
    filtres = {
        "all": lambda a: True,
        "active": lambda a: a["status"] == "active",
        "disconnected": lambda a: a["status"] == "disconnected",
        "down24": lambda a: a["down24"],
        "never": lambda a: a["status"] in ("never_connected", "pending"),
        "outdated": lambda a: a["outdated"],
        "silent": lambda a: a["silent"] is True,
    }

    def ordre(a: dict) -> tuple:
        """Le plus urgent en tête : hors ligne depuis plus de 24 h, puis déconnectés (le plus ancien d'abord), puis
        par nom."""
        deconnecte = a["status"] == "disconnected"
        return (not a["down24"], not deconnecte, (a["status_since"] or "") if deconnecte else "", (a["name"] or "").casefold())

    @app.get("/api/v1/parc")
    def parc(client: str | None = None, filtre: str | None = Query(default=None, max_length=20),
             q: str | None = Query(default=None, max_length=100), page: int = 1, per_page: int = 50,
             user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        tenant = tenant_for(user, client)
        team = user.role in ("analyst", "manager")
        now = utcnow()
        known = events_known(tenant)
        rows = db.scalars(select(WazuhAgent).where(WazuhAgent.tenant_id == tenant.id).order_by(WazuhAgent.name)).all()
        imp, tickets = importance_by_agent(db, tenant), (open_tickets(db, tenant) if team else {})
        agents = [agent_view(a, tenant, now, team, imp, tickets, known) for a in rows]
        versions: dict[str, int] = {}
        for a in agents:
            if a["version"]:
                versions[a["version"]] = versions.get(a["version"], 0) + 1
        # Pagination côté serveur : un parc peut compter des milliers d'agents (20 000 au plus par relevé).
        counts = {k: sum(1 for a in agents if fn(a)) for k, fn in filtres.items()}
        garder = filtres.get(filtre or "all", filtres["all"])
        needle = (q or "").strip().casefold()
        matched = sorted((a for a in agents if garder(a) and (not needle or needle in " ".join(
            str(x) for x in (a["name"], a["id"], a["ip"], a["os"], " ".join(a["groups"])) if x).casefold())), key=ordre)
        per_page = per_page if per_page in (25, 50, 100) else 50
        pages = max(1, -(-len(matched) // per_page))
        page = min(max(1, page), pages)
        audit.record(db, user.username, "parc.view", "tenant", tenant.key, tenant.id, {"agents": len(agents)})
        commit(db)
        out = {
            "client": {"key": tenant.key, "name": tenant.name},
            "clients": [{"key": t.key, "name": t.name} for t in sorted(user.tenants, key=lambda t: t.key)],
            "configured": wa.api_configured(tenant), "manager_version": tenant.wazuh_manager_version,
            "polled_at": rfc3339(tenant.wazuh_agents_polled_at), "poll_interval_s": settings.wazuh_agents_poll_s,
            "events_known": known, "total": len(agents), "counts": counts, "matched": len(matched),
            "page": page, "pages": pages, "per_page": per_page,
            "agents": matched[(page - 1) * per_page: page * per_page],
            "versions": [{"version": v, "count": n, "gap": wa.version_gap(v, tenant.wazuh_manager_version)}
                         for v, n in sorted(versions.items(), key=lambda x: wa.version_tuple(x[0]) or (0, 0, 0), reverse=True)],
        }
        # Le client sait que le relevé est en échec, l'équipe sait pourquoi.
        out["error"] = tenant.wazuh_agents_error if team else (bool(tenant.wazuh_agents_error) or None)
        return out

    @app.get("/api/v1/parc/{client}/agents/{agent_id}")
    def agent_detail(client: str, agent_id: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        tenant = tenant_for(user, client)
        team = user.role in ("analyst", "manager")
        a = db.scalars(select(WazuhAgent).where(WazuhAgent.tenant_id == tenant.id, WazuhAgent.agent_id == agent_id[:16])).first()
        if a is None:
            raise HTTPException(404, "Agent inconnu.")
        now = utcnow()
        # Frises sur 30 jours au plus : le dernier état avant la période et les changements de la période, jamais tout
        # l'historique (conservé sans limite). Les 30 derniers changements sont lus à part.
        events = wa.history_window(db, {tenant.id: tenant}, now - timedelta(days=30), now, a.agent_id).get((tenant.id, a.agent_id), [])
        recent = db.scalars(select(WazuhAgentEvent).where(WazuhAgentEvent.tenant_id == tenant.id,
                                                          WazuhAgentEvent.agent_id == a.agent_id,
                                                          WazuhAgentEvent.source == (tenant.wazuh_api_url or ""))
                            .order_by(WazuhAgentEvent.at.desc(), WazuhAgentEvent.id.desc()).limit(30)).all()
        week = wa.timeline(events, now - timedelta(days=7), now)
        month = wa.timeline(events, now - timedelta(days=30), now)
        span = 7 * 86400
        out = agent_view(a, tenant, now, team, importance_by_agent(db, tenant),
                         open_tickets(db, tenant) if team else {}, events_known(tenant))
        out.update({
            "availability_7d": wa.availability(week), "availability_30d": wa.availability(month),
            "timeline_7d": [{"status": s["status"], "share": round((s["end"] - s["start"]).total_seconds() / span, 4)} for s in week],
            "changes": [{"at": rfc3339(e.at), "status": e.status, "previous": e.previous} for e in recent],
        })
        if team:
            out["tickets"] = [t for t, in db.execute(select(Ticket.ref).where(Ticket.tenant_id == tenant.id,
                              Ticket.agent_id == a.agent_id, Ticket.status.in_(OPEN)).order_by(Ticket.created_at.desc()))]
        audit.record(db, user.username, "parc.agent_view", "tenant", tenant.key, tenant.id, {"agent": a.agent_id})
        commit(db)
        return out

    @app.put("/api/v1/parc/{client}/agents/{agent_id}/importance")
    def agent_importance(client: str, agent_id: str, body: ImportanceIn, user: User = Depends(current_user),
                         db: DbSession = Depends(get_db)):
        """Règle l'importance d'un équipement pour le client (standard, sensible, vital), tenue dans Keryx sur la
        fiche de l'agent [PDIS IV.2.1.w ; ADR-0047]. Elle sert au calcul de la gravité des prochains tickets de cet
        équipement ; les tickets existants ne changent pas. Réservé au manager d'équipe, tracé."""
        ctx.require_role(user, "manager")
        tenant = tenant_for(user, client)
        a = db.scalars(select(WazuhAgent).where(WazuhAgent.tenant_id == tenant.id, WazuhAgent.agent_id == agent_id[:16])).first()
        if a is None or not a.name:
            raise HTTPException(404, "Agent inconnu.")
        if body.importance is not None and body.importance not in IMPORTANCES:
            raise HTTPException(422, f"Importance attendue parmi : {', '.join(IMPORTANCES)}.")
        tenant = db.get(Tenant, tenant.id)
        fiches = dict(tenant.importance_equipements or {})
        avant = fiches.get(a.name)
        if body.importance is None:
            fiches.pop(a.name, None)
        else:
            if a.name not in fiches and len(fiches) >= IMPORTANCES_MAX:
                raise HTTPException(422, "Trop de fiches d'importance pour ce client.")
            fiches[a.name] = body.importance
        tenant.importance_equipements = fiches or None
        audit.record(db, user.username, "parc.importance", "tenant", tenant.key, tenant.id,
                     {"agent": a.agent_id, "nom": a.name, "avant": avant, "importance": body.importance})
        commit(db)
        return {"id": a.agent_id, "name": a.name, "importance": body.importance,
                "importance_source": "fiche" if body.importance else None}

    @app.post("/api/v1/parc/{client}/refresh")
    def refresh(client: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        team_only(user)
        tenant = tenant_for(user, client)
        if not wa.api_configured(tenant):
            raise HTTPException(409, "L'accès à l'API Wazuh n'est pas configuré pour ce client (Administration, Clients).")
        if not refresh_limiter.allow(tenant.key, db):
            raise HTTPException(429, "Un relevé vient d'être demandé pour ce client : réessayer dans une minute.")
        lock = tenant_lock(tenant.id)
        if not lock.acquire(timeout=40):
            raise HTTPException(409, "Un relevé est déjà en cours pour ce client.")
        try:
            # Entre instances, ou entre l'API et le worker : le verrou est rendu avec la transaction.
            if not verrou_essaye(db, VERROU_RELEVE, tenant.id):
                raise HTTPException(409, "Un relevé est déjà en cours pour ce client.")
            result = refresh_tenant(db, settings, box, tenant)
            audit.record(db, user.username, "parc.refresh", "tenant", tenant.key, tenant.id,
                         {k: v for k, v in result.items() if k != "erreur"} | ({"echec": True} if "erreur" in result else {}))
            commit(db)
        finally:
            lock.release()
        if "erreur" in result:
            raise HTTPException(502, result["erreur"])
        return result

    @app.get("/api/v1/parc/{client}/export.csv", dependencies=[Depends(ctx.compter_export)])
    def export(client: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        team_only(user)
        tenant = tenant_for(user, client)
        now = utcnow()
        imp, tickets = importance_by_agent(db, tenant), open_tickets(db, tenant)
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")
        w.writerow(["agent", "nom", "adresse", "systeme", "version", "ecart_version", "etat", "depuis", "dernier_contact",
                    "dernier_evenement", "importance", "groupes", "tickets_ouverts"])
        safe = lambda v: ("'" + v) if isinstance(v, str) and v[:1] and v[:1] in "=+-@\t\r" else v  # noqa: E731 - formule
        rows = db.scalars(select(WazuhAgent).where(WazuhAgent.tenant_id == tenant.id).order_by(WazuhAgent.name)).all()
        for a in rows:
            f = wa.flags(a, tenant.wazuh_manager_version, now, events_known(tenant))
            w.writerow([safe(x) for x in (a.agent_id, a.name, a.ip or "", " ".join(x for x in (a.os_name, a.os_version) if x),
                        a.version or "", f["version_gap"] or "", a.status, rfc3339(a.status_since),
                        rfc3339(a.last_keepalive) or "", rfc3339(a.last_event_at) or "", imp.get(a.agent_id) or "",
                        ",".join(a.groups or []), tickets.get(a.agent_id, 0))])
        audit.record(db, user.username, "parc.export", "tenant", tenant.key, tenant.id, {"agents": len(rows)})
        commit(db)
        return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="endpoints-{tenant.key}.csv"'})

    @app.post("/api/v1/parc/{client}/agents/{agent_id}/ticket", status_code=201)
    def disconnected_ticket(client: str, agent_id: str, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Ticket « agent déconnecté », ouvert à la main par l'équipe (pas de ticket automatique : décision du
        mainteneur, 24/11/2026). Il passe par l'ingestion ordinaire : dédoublonnage, notifications, audit."""
        team_only(user)
        tenant = tenant_for(user, client)
        a = db.scalars(select(WazuhAgent).where(WazuhAgent.tenant_id == tenant.id, WazuhAgent.agent_id == agent_id[:16])).first()
        if a is None:
            raise HTTPException(404, "Agent inconnu.")
        if a.status != "disconnected":
            raise HTTPException(409, "Cet agent n'est pas déconnecté.")
        since = as_utc(a.status_since)
        alert = {
            "id": f"keryx-parc-{a.agent_id}-{int(since.timestamp())}",
            "timestamp": since.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
            # Niveau 10 (Moyenne), jamais sous le seuil d'ingestion de l'instance : le ticket demandé est toujours créé.
            "rule": {"id": "keryx-agent-deconnecte", "level": min(16, max(10, settings.min_rule_level)), "groups": ["keryx_parc"],
                     "description": "Agent Wazuh déconnecté : plus de contact avec le manager"},
            "agent": {"id": a.agent_id, "name": a.name, "ip": a.ip or "",
                      "labels": {"importance": importance_by_agent(db, tenant).get(a.agent_id) or "standard"}},
            "location": "keryx/parc", "decoder": {"name": "keryx"},
            "full_log": f"Dernier contact avec le manager : {rfc3339(a.last_keepalive) or 'inconnu'} ; "
                        f"déconnecté depuis {rfc3339(a.status_since)} (relevé de l'API Wazuh par Keryx).",
        }
        try:
            result = ingest_alert(db, settings, tenant, alert, user.username)
        except AlertRejected as exc:
            db.rollback()
            raise HTTPException(422, str(exc)) from None
        if result.status == "ignored" or result.ticket is None:
            db.rollback()
            raise HTTPException(422, f"Le ticket n'a pas été créé : {result.reason or 'alerte ignorée'}.")
        audit.record(db, user.username, "parc.ticket", "tenant", tenant.key, tenant.id,
                     {"agent": a.agent_id, "ticket": result.ticket.ref, "resultat": result.status})
        notif_ids = immediat(settings, [n.id for n in result.notifications if n.status == "en_attente"])
        commit(db)
        # Notifications du client envoyées après l'enregistrement, comme pour une alerte reçue de Wazuh.
        return JSONResponse({"ref": result.ticket.ref, "status": result.status}, status_code=201,
                            background=BackgroundTask(send_pending, ctx.SessionLocal, settings, notif_ids) if notif_ids else None)
