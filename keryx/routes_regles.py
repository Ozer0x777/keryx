"""Catalogue des règles de détection Wazuh par client et indicateurs par règle (ADR-0040).

[PDIS IV.2.1.i liste des règles par client ; IV.5.1.e règles les plus déclenchées ; IV.3.8.g cloisonnement] Réservé
à l'équipe (analyste, manager), sur ses seuls clients : un client hors périmètre reçoit la même réponse qu'un client
inexistant. L'Admin et le Client n'y ont pas accès. Keryx n'agit pas sur Wazuh (ADR-0030) : il génère la règle Wazuh des
réglages validés (lot 5 : XML 4.x ; lot 9 : Sigma pour un client en Wazuh 5, routes_regles5.py), que l'équipe dépose à
la main, ou qu'il envoie lui-même pour un client qui a donné son accord écrit (lots 8 et 9).
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import UTC, date, datetime, timedelta
from typing import Literal

from fastapi import Depends, HTTPException, Path, Query, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from starlette.background import BackgroundTask

from sqlalchemy.exc import IntegrityError

from types import SimpleNamespace

from . import audit, bulletin_regles, regles, reglages, routes_regles5, wazuh_regles, wazuh_xml
from . import wazuh_agents as wa
from . import wazuh_sigma
from . import wazuh_context as wz
from .db import verrouiller_ligne
from .ids import as_utc, rfc3339, utcnow
from .ingest import AlertRejected, ingest_alert
from .notify import immediat, send_pending
from .models import AlerteEcartee, EnvoiRegles, RawAlert, Reglage, ReglageEvent, ReglagePreuve, RegleClient, Tenant, Ticket, User

REGLE = r"^[A-Za-z0-9_.-]{1,32}$"     # même forme que la criticité imposée par règle (routes_politique.py)
MAX_TICKETS_DETAIL = 50
REF_TICKET = r"^[A-Z0-9]{1,16}-[0-9]{1,9}$"
KERYX_EXCEPTION = "Keryx n'applique que des exceptions ciblées : choisir « Dans Wazuh, à la main » pour ce type de tuning."
ECARTEES_PAGE = 50


class ReglageIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client: str = Field(max_length=16)
    rule_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    type: Literal["exception", "niveau", "desactivation", "nouvelle_regle"]
    application: Literal["wazuh_manuel", "keryx"] = "wazuh_manuel"
    origine: Literal["faux_positifs", "demande_client", "veille", "seuil", "autre"]
    motif: str = Field(default="", max_length=5000)
    definition: reglages.Definition = Field(default_factory=reglages.Definition)
    tickets: list[str] = Field(default_factory=list, max_length=100)
    demande_client_at: datetime | None = None


class ReglagePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["exception", "niveau", "desactivation", "nouvelle_regle"] | None = None
    application: Literal["wazuh_manuel", "keryx"] | None = None
    origine: Literal["faux_positifs", "demande_client", "veille", "seuil", "autre"] | None = None
    motif: str | None = Field(default=None, max_length=5000)
    definition: reglages.Definition | None = None
    demande_client_at: datetime | None = None


class StatutIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    statut: Literal["a_examiner", "propose", "valide", "deploye", "verifie", "abandonne"]
    motif: str | None = Field(default=None, max_length=2000)
    version_regles: str | None = Field(default=None, max_length=120)
    fin_jours: int | None = Field(default=None, ge=1, le=reglages.FIN_MAX_J)   # exception appliquée par Keryx


class ProlongerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    jours: int = Field(ge=1, le=reglages.FIN_MAX_J)
    motif: str = Field(min_length=reglages.COMMENTAIRE_MIN, max_length=2000)


class PreuvesIn(BaseModel):
    """Des tickets désignés, ou tous les faux positifs de la règle qui ne sont pas encore cités."""
    model_config = ConfigDict(extra="forbid")
    tickets: list[str] = Field(default_factory=list, max_length=100)
    faux_positifs: bool = False


PREUVES_LOT_MAX = 500     # tickets ajoutés par demande : au-delà, l'écran propose d'ajouter le reste


def register(app, ctx) -> None:
    get_db, current_user, require_role = ctx.get_db, ctx.current_user, ctx.require_role
    settings = ctx.settings

    def perimetre(user: User, client: str | None) -> dict:
        tenants = {t.id: t for t in user.tenants}
        if client:
            tenants = {i: t for i, t in tenants.items() if t.key == client.upper()}
            if not tenants:
                raise HTTPException(404, "Client inconnu.")
        return tenants

    @app.get("/api/v1/regles")
    def liste(client: str | None = Query(default=None, max_length=16), q: str | None = Query(default=None, max_length=200),
              fenetre: int = Query(default=regles.FENETRE_DEFAUT_J, ge=1, le=366), tri: str = Query(default="fp"),
              limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0),
              user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Règles vues chez les clients de l'équipe, avec leurs indicateurs sur les `fenetre` derniers jours."""
        require_role(user, "analyst", "manager")
        if tri not in regles.TRIS:
            raise HTTPException(422, f"Tri attendu parmi : {', '.join(regles.TRIS)}.")
        tenants = perimetre(user, client)
        end = utcnow()
        items = regles.catalogue(db, tenants, end - timedelta(days=fenetre), end)
        if q:
            m = q.strip().lower()
            items = [x for x in items if m in x["rule_id"].lower() or m in (x["description"] or "").lower()
                     or any(m == g.lower() for g in x["groupes"])]
        items = regles.trier(items, tri)
        return {"fenetre_jours": fenetre, "depuis": rfc3339(end - timedelta(days=fenetre)), "jusqu_a": rfc3339(end),
                "total": len(items), "items": items[offset:offset + limit]}

    @app.get("/api/v1/regles/{client}/{rule_id}")
    def detail(client: str = Path(max_length=16), rule_id: str = Path(pattern=REGLE),
               fenetre: int = Query(default=regles.FENETRE_DEFAUT_J, ge=1, le=366),
               user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Une règle chez un client : indicateurs, répartition par agent sur la fenêtre, tickets les plus récents."""
        require_role(user, "analyst", "manager")
        tenants = perimetre(user, client)
        (tid, tenant), = tenants.items()
        r = db.scalars(select(RegleClient).where(RegleClient.tenant_id == tid, RegleClient.rule_id == rule_id)).first()
        end = utcnow()
        start = end - timedelta(days=fenetre)
        ind = regles.indicateurs(db, tenants, start, end, rule_id).get((tid, rule_id))
        recents = db.scalars(select(Ticket).where(Ticket.tenant_id == tid, Ticket.rule_id == rule_id)
                             .order_by(Ticket.created_at.desc()).limit(MAX_TICKETS_DETAIL)).all()
        if r is None and not recents:
            raise HTTPException(404, "Rule inconnue pour ce client.")
        agents: dict[str, dict] = {}
        for nom, verdict in db.execute(select(Ticket.agent_name, Ticket.verdict).where(
                Ticket.tenant_id == tid, Ticket.rule_id == rule_id, Ticket.created_at >= start, Ticket.created_at < end)):
            a = agents.setdefault(nom or "", {"agent": nom or "", "tickets": 0, "faux_positifs": 0, "vrais_positifs": 0})
            a["tickets"] += 1
            a["faux_positifs"] += verdict == "faux_positif"
            a["vrais_positifs"] += verdict in regles.VRAIS_POSITIFS
        return {**regles.vue(tenant, rule_id, r, ind), "fenetre_jours": fenetre,
                "agents": sorted(agents.values(), key=lambda a: (-a["tickets"], a["agent"])),
                "tickets_recents": [{"ref": t.ref, "titre": t.title, "statut": t.status, "verdict": t.verdict,
                                     "criticite": t.gravite or t.criticite_initiale, "agent": t.agent_name,
                                     "cree_le": rfc3339(t.created_at)} for t in recents]}

    # ------------------------------------------------------------------ réglages (ADR-0040, lot 3)
    commit = ctx.commit

    def charger(user: User, ref: str, db: DbSession, verrou: bool = False) -> tuple[Reglage, Tenant]:
        """Réglage d'un client de l'équipe ; un réglage d'un autre client répond comme un réglage inexistant."""
        siens = {t.id: t for t in user.tenants}
        r = db.scalars(select(Reglage).where(Reglage.ref == ref.upper())).first()
        if r is None or r.tenant_id not in siens:
            raise HTTPException(404, "Tuning inconnu.")
        if verrou:
            r = verrouiller_ligne(db, Reglage, r.id)
        return r, siens[r.tenant_id]

    def preuves_valides(db: DbSession, tenant: Tenant, rule_id: str | None, refs: list[str]) -> list[Ticket]:
        refs = sorted({x.strip().upper() for x in refs})
        tickets = db.scalars(select(Ticket).where(Ticket.ref.in_(refs), Ticket.tenant_id == tenant.id)).all() if refs else []
        trouves = {t.ref: t for t in tickets}
        manquants = [x for x in refs if x not in trouves]
        if manquants:
            raise HTTPException(422, f"Tickets inconnus pour ce client : {', '.join(manquants[:10])}.")
        autres = [t.ref for t in tickets if rule_id and t.rule_id != rule_id]
        if autres:
            raise HTTPException(422, f"Ces tickets ne viennent pas de la rule {rule_id} : {', '.join(autres[:10])}.")
        return tickets

    evenement = reglages.evenement

    def resume(r: Reglage, tenant: Tenant, description: str | None, nb_preuves: int, nb_ecartees: int = 0) -> dict:
        actif = (r.application == "keryx" and r.statut in reglages.ACTIFS and r.fin_at is not None
                 and as_utc(r.fin_at) > utcnow())
        return {"ref": r.ref, "client": tenant.key, "rule_id": r.rule_id, "regle_description": description,
                "fin_at": rfc3339(r.fin_at) if r.fin_at else None, "ecartees": nb_ecartees, "actif_keryx": actif,
                "type": r.type, "application": r.application, "origine": r.origine, "statut": r.statut,
                "motif": r.motif, "cree_par": r.cree_par, "propose_par": r.propose_par, "valide_par": r.valide_par,
                "deploye_at": rfc3339(r.deploye_at) if r.deploye_at else None, "preuves": nb_preuves,
                "created_at": rfc3339(r.created_at), "updated_at": rfc3339(r.updated_at)}

    def descriptions(db: DbSession, items: list[Reglage]) -> dict:
        cles = {(r.tenant_id, r.rule_id) for r in items if r.rule_id}
        if not cles:
            return {}
        rows = db.scalars(select(RegleClient).where(RegleClient.tenant_id.in_({c[0] for c in cles}),
                                                    RegleClient.rule_id.in_({c[1] for c in cles})))
        return {(x.tenant_id, x.rule_id): x.description for x in rows}

    def faux_positifs_non_cites(r: Reglage):
        """Tickets du client classés faux positifs sur la règle, sans ceux qui sont déjà des preuves du réglage."""
        return (Ticket.tenant_id == r.tenant_id, Ticket.rule_id == r.rule_id, Ticket.verdict == "faux_positif",
                Ticket.id.not_in(select(ReglagePreuve.ticket_id).where(ReglagePreuve.reglage_id == r.id)))

    def vue_complete(db: DbSession, r: Reglage, tenant: Tenant) -> dict:
        non_cites = 0 if not r.rule_id or r.statut in reglages.TERMINAUX else db.scalar(
            select(func.count()).select_from(Ticket).where(*faux_positifs_non_cites(r)))
        preuves = db.execute(select(Ticket, ReglagePreuve).join(ReglagePreuve, ReglagePreuve.ticket_id == Ticket.id)
                             .where(ReglagePreuve.reglage_id == r.id).order_by(Ticket.created_at.desc())).all()
        events = db.scalars(select(ReglageEvent).where(ReglageEvent.reglage_id == r.id)
                            .order_by(ReglageEvent.created_at, ReglageEvent.id)).all()
        nb_ecartees = db.scalar(select(func.count()).select_from(AlerteEcartee).where(AlerteEcartee.reglage_id == r.id))
        return {**resume(r, tenant, descriptions(db, [r]).get((r.tenant_id, r.rule_id)), len(preuves), nb_ecartees),
                "definition": r.definition or {}, "version_regles": r.version_regles, "numero_wazuh": r.numero_wazuh,
                "demande_client_at": rfc3339(r.demande_client_at) if r.demande_client_at else None,
                "transitions": list(reglages.TRANSITIONS[r.statut]),
                "dates": {k: rfc3339(getattr(r, f"{k}_at")) if getattr(r, f"{k}_at") else None
                          for k in ("propose", "valide", "deploye", "verifie", "clos")},
                "deploye_par": r.deploye_par, "verifie_par": r.verifie_par, "clos_par": r.clos_par,
                "liste_preuves": [{"ref": t.ref, "titre": t.title, "statut": t.status, "verdict": t.verdict,
                                   "agent": t.agent_name, "cree_le": rfc3339(t.created_at), "ajoute_par": p.ajoute_par}
                                  for t, p in preuves],
                "faux_positifs_non_cites": non_cites,
                "historique": [{"at": rfc3339(e.created_at), "par": e.actor, "action": e.action, "details": e.details}
                               for e in events]}

    # ------------------------------------------------------------------ envoi par Keryx à Wazuh 4.x (lot 8)
    ENVOI_PERIME = timedelta(minutes=10)
    REJEU_FENETRE = timedelta(days=90)
    ENVOIS_LISTE = 20

    def raisons_envoi(db: DbSession, t: Tenant) -> list[dict]:
        """Ce qui empêche Keryx d'écrire dans le manager du client ; vide : envoi possible."""
        if v5.est(t):
            return v5.raisons_envoi(db, t)
        out = []
        partage = reglages.manager_partage(db, t)
        if partage:
            out.append(wazuh_xml.message("Manager tenu pour partagé : {raison} Keryx n'écrit que sur un manager dédié au "
                                         "client (un compte qui écrit des rules agit sur tous les clients du manager).",
                                         raison=partage))
        if not t.wazuh_api_url:
            out.append(wazuh_xml.message("Adresse de l'API du manager Wazuh non configurée (Administration)."))
        if not t.wazuh_regles_accord:
            out.append(wazuh_xml.message("Accord écrit du client non enregistré (Administration)."))
        if not (t.wazuh_regles_user and t.wazuh_regles_password):
            out.append(wazuh_xml.message("Compte d'écriture des rules non configuré (Administration)."))
        return out

    def config_ecriture(t: Tenant) -> wa.ApiConfig:
        """Connecteur d'écriture du client. Réglage absent ou refusé (adresse de l'API retirée ou devenue invalide après
        un envoi, compte d'écriture effacé) : 409 avec ce qu'il faut corriger, jamais une erreur interne. À appeler
        avant de poser le verrou de l'envoi."""
        if not t.wazuh_api_url:
            raise HTTPException(409, "Adresse de l'API du manager Wazuh non configurée (Administration).")
        if not (t.wazuh_regles_user and t.wazuh_regles_password):
            raise HTTPException(409, "Compte d'écriture des rules non configuré (Administration).")
        try:
            endpoint = wz.parse_indexer_url(t.wazuh_api_url, settings.wazuh_allow_loopback)
        except wz.ConfigError as exc:
            raise HTTPException(409, "Adresse de l'API du manager Wazuh refusée, à corriger dans l'Administration "
                                     "(le message parle de l'indexer, la rule est la même) : " + str(exc)) from exc
        return wa.ApiConfig(endpoint=endpoint,
                            username=ctx.box.decrypt(t.wazuh_regles_user, f"wazuh_regles_user:{t.id}"),
                            password=ctx.box.decrypt(t.wazuh_regles_password, f"wazuh_regles_password:{t.id}"),
                            tls_verify=t.wazuh_tls_verify, ca_pem=t.wazuh_ca_pem,
                            allow_loopback=settings.wazuh_allow_loopback)

    def vue_envoi(e: EnvoiRegles, dernier: bool) -> dict:
        return {"id": e.id, "statut": e.statut, "par": e.par, "cree_le": rfc3339(e.created_at), "fichier": e.fichier,
                "sha256": e.sha256, "precedent_sha256": e.precedent_sha256, "precedent_absent": e.precedent is None,
                "reglages": e.reglages, "essai": e.essai, "message": e.message,
                "avertissements": wazuh_regles.avertissements(e.message) if e.statut == "recharge" else [],
                "version_wazuh": e.version_wazuh, "recharge_par": e.recharge_par,
                "recharge_le": rfc3339(e.recharge_at) if e.recharge_at else None, "deployes": e.deployes,
                "annule_par": e.annule_par, "annule_le": rfc3339(e.annule_at) if e.annule_at else None,
                "dernier": dernier}

    def envois_de(db: DbSession, t: Tenant) -> list[EnvoiRegles]:
        return db.scalars(select(EnvoiRegles).where(EnvoiRegles.tenant_id == t.id)
                          .order_by(EnvoiRegles.created_at.desc(), EnvoiRegles.id.desc()).limit(ENVOIS_LISTE)).all()

    def liberer_perimes(db: DbSession, t: Tenant) -> None:
        """Un envoi resté « en cours » (processus interrompu) ne bloque pas les suivants plus de 10 minutes."""
        for e in db.scalars(select(EnvoiRegles).where(EnvoiRegles.tenant_id == t.id, EnvoiRegles.verrou.is_not(None))):
            if as_utc(e.updated_at) < utcnow() - ENVOI_PERIME:
                e.verrou = None
                if e.statut == "en_cours":
                    e.statut, e.message = "erreur", "Envoi interrompu avant sa fin : vérifier le fichier sur le manager."

    def prendre(db: DbSession, e: EnvoiRegles, t: Tenant) -> None:
        """Verrou de l'envoi (unique par client), posé et validé avant tout appel au manager."""
        e.verrou, e.updated_at = t.id, utcnow()
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(409, "Une opération sur le fichier de rules de ce client est déjà en cours.") from exc

    def echantillons(db: DbSession, t: Tenant, refs: list[str]) -> list[tuple]:
        """Alertes conservées à rejouer : pour chaque réglage du fichier, jusqu'à 5 alertes qu'il vise et 5 autres de la
        même règle, sur 90 jours. Rend (réglage, alerte visée, événement, agent)."""
        out: list[tuple] = []
        items = db.scalars(select(Reglage).where(Reglage.tenant_id == t.id, Reglage.ref.in_(refs),
                                                 Reglage.numero_wazuh.is_not(None))).all() if refs else []
        for r in items:
            vises, autres = [], []
            for p in db.scalars(select(RawAlert.payload).join(Ticket, RawAlert.ticket_id == Ticket.id).where(
                    Ticket.tenant_id == t.id, Ticket.rule_id == r.rule_id, RawAlert.received_at >= utcnow() - REJEU_FENETRE)
                    .order_by(RawAlert.received_at.desc()).limit(200)):
                try:
                    a = json.loads(p)
                except ValueError:
                    continue
                ev = wazuh_regles.evenement(a)
                if ev is None:
                    continue
                vise = r.type != "exception" or reglages.correspond(r, a)
                lot = vises if vise else autres
                if len(lot) < wazuh_regles.REJEU_PAR_REGLAGE:
                    lot.append((r, vise, ev, str((a.get("agent") or {}).get("name") or "")[:200]))
                if len(vises) >= wazuh_regles.REJEU_PAR_REGLAGE and len(autres) >= wazuh_regles.REJEU_PAR_REGLAGE:
                    break
            out += vises + autres
        return out[:wazuh_regles.REJEU_MAX]

    def essayer(s: wazuh_regles.Session, lots: list[tuple], refs: list[str]) -> dict:
        details, c = [], {"ok": 0, "ko": 0, "non_concluant": 0}
        for r, vise, (event, fmt, location), agent in lots:
            res = wazuh_regles.rejouer(s, event, fmt, location)
            v = wazuh_regles.verdict(vise, r.numero_wazuh, r.rule_id, res)
            c[v] += 1
            details.append({"reglage": r.ref, "numero": r.numero_wazuh, "vise": vise, "agent": agent,
                            "regle_obtenue": res["regle"], "niveau": res["niveau"], "verdict": v})
        rejoues = {d["reglage"] for d in details}
        return {"rejouees": len(details), **c, "sans_alerte": [x for x in refs if x not in rejoues], "details": details}

    @app.get("/api/v1/envoi-regles/{client}")
    def etat_envoi(client: str = Path(max_length=16), user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Envoi possible ou non (avec les raisons), fichier à envoyer, derniers envois."""
        require_role(user, "analyst", "manager")
        t = le_client(db, user, client)
        envois = envois_de(db, t)
        try:
            _, f, _ = construire(db, user, client)
            db.rollback()                     # aperçu : un numéro attribué ici le sera de nouveau à l'envoi
            courant = f["sha256"]
        except HTTPException:
            courant = None
        raisons = raisons_envoi(db, t)
        actif = next((e for e in envois if e.statut in ("depose", "recharge")), None)
        return {"client": t.key, "disponible": not raisons, "raisons": [r["texte"] for r in raisons],
                "raisons_i18n": raisons, "accord": t.wazuh_regles_accord, "compte": bool(t.wazuh_regles_user),
                "fichier": wazuh_sigma.nom_fichier(t.key) if v5.est(t) else wazuh_xml.nom_fichier(t.key),
                "format": wazuh_sigma.FORMAT if v5.est(t) else wazuh_xml.FORMAT, "sha256_courant": courant,
                "a_jour": bool(actif and actif.sha256 == courant and actif.statut == "recharge"),
                "en_cours": any(e.verrou for e in envois),
                "envois": [vue_envoi(e, i == 0) for i, e in enumerate(envois)]}

    @app.post("/api/v1/envoi-regles/{client}", status_code=201)
    def envoyer(client: str = Path(max_length=16), user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Dépose le fichier du client sur son manager et le teste en rejouant les alertes conservées (logtest), sans
        recharger l'analyse : la règle de Keryx doit s'appliquer aux alertes visées, et à elles seules. Essai refusé ou
        erreur : le fichier précédent est remis. Le rechargement reste décidé par un manager [PDIS IV.2.1.m, n, o]."""
        require_role(user, "manager")
        t = le_client(db, user, client)
        if v5.est(t):
            return v5.envoyer(db, user, t)
        raisons = raisons_envoi(db, t)
        if raisons:
            raise HTTPException(409, raisons[0]["texte"])
        _, f, _ = construire(db, user, client)
        liberer_perimes(db, t)
        refs = [x["ref"] for x in f["inclus"]]
        e = EnvoiRegles(tenant_id=t.id, statut="en_cours", par=user.username, fichier=f["nom"], sha256=f["sha256"],
                        contenu=f["contenu"], reglages=refs, essai={}, deployes=[])
        cfg = config_ecriture(t)
        db.add(e)
        prendre(db, e, t)                 # valide aussi les numéros attribués par construire()
        lots = echantillons(db, t, refs)
        s = wazuh_regles.Session(cfg)
        depose, remis = False, None
        try:
            e.version_wazuh = wazuh_regles.version(s)
            if (wazuh_xml.version_majeure(e.version_wazuh) or 0) != 4:
                raise wazuh_regles.Refus(f"Manager Wazuh {e.version_wazuh or 'de version inconnue'} : Keryx n'envoie de "
                                         "rules qu'à un manager Wazuh 4.x.")
            e.precedent = wazuh_regles.lire(s, e.fichier)
            e.precedent_sha256 = hashlib.sha256(e.precedent.encode()).hexdigest() if e.precedent is not None else None
            if e.contenu:
                wazuh_regles.deposer(s, e.fichier, e.contenu)
            else:
                wazuh_regles.supprimer(s, e.fichier)        # aucun réglage : plus de règle Keryx sur le manager
            depose = True
            e.essai = essayer(s, lots, refs)
            if e.essai["ko"]:
                wazuh_regles.remettre(s, e.fichier, e.precedent)
                remis = True
                e.statut, e.message = "refuse", ("Essai refusé : la rule de Keryx s'applique à une alerte qu'elle ne vise "
                                                 "pas, ou pas à une alerte visée. Le fichier précédent a été remis.")
            else:
                e.statut = "depose"
        except (wa.ApiError, wazuh_regles.Refus) as exc:
            texte = exc.message
            if depose and not remis:
                try:
                    wazuh_regles.remettre(s, e.fichier, e.precedent)
                    texte += " Le fichier précédent a été remis."
                except wa.ApiError as exc2:
                    texte += f" Le fichier précédent N'A PAS pu être remis ({exc2.message}) : vérifier le manager."
            e.statut, e.message = "erreur", texte
        except Exception:
            # Défaut inattendu : le fichier précédent est remis si possible et le verrou libéré, puis l'erreur remonte.
            if depose and not remis:
                try:
                    wazuh_regles.remettre(s, e.fichier, e.precedent)
                except Exception:  # noqa: BLE001 - l'erreur d'origine prime
                    pass
            db.rollback()
            e = db.get(EnvoiRegles, e.id)
            e.statut, e.message, e.verrou = "erreur", "Erreur interne pendant l'envoi : vérifier le fichier sur le manager.", None
            db.commit()
            raise
        finally:
            s.close()
        e.verrou, e.updated_at = None, utcnow()
        audit.record(db, user.username, "reglage.envoi_wazuh", "tenant", t.key, t.id,
                     {"fichier": e.fichier, "sha256": e.sha256, "precedent_sha256": e.precedent_sha256,
                      "statut": e.statut, "reglages": refs, "version_wazuh": e.version_wazuh,
                      "essai": {k: e.essai.get(k) for k in ("rejouees", "ok", "ko", "non_concluant")} if e.essai else None,
                      **({"message": e.message} if e.message else {})})
        commit(db)
        return vue_envoi(e, True)

    def dernier_envoi(db: DbSession, t: Tenant, ident: str, statuts: tuple) -> EnvoiRegles:
        envois = envois_de(db, t)
        if not envois or envois[0].id != ident:
            raise HTTPException(409, "Seul le dernier envoi peut être rechargé ou annulé.")
        e = envois[0]
        if e.fichier.endswith(v5.SUFFIXE) != v5.est(t):
            raise HTTPException(409, "Cet envoi a été fait pour une autre version de Wazuh : il ne se reprend plus.")
        if e.statut not in statuts:
            raise HTTPException(409, "Cet envoi n'est pas dans un état qui le permet.")
        return e

    def declarer_deploye(db: DbSession, t: Tenant, e: EnvoiRegles, qui: str, now: datetime) -> None:
        version = f"{e.fichier} {e.sha256[:12]}"
        e.version_avant = t.version_regles
        deployes = []
        for r in db.scalars(select(Reglage).where(Reglage.tenant_id == t.id, Reglage.ref.in_(e.reglages or []),
                                                  Reglage.statut == "valide")).all():
            r = verrouiller_ligne(db, Reglage, r.id)
            if r.statut != "valide":
                continue
            r.statut, r.deploye_par, r.deploye_at, r.version_regles, r.updated_at = "deploye", qui, now, version, now
            evenement(db, r, qui, "statut", {"de": "valide", "vers": "deploye", "envoi": e.id,
                                             "version_regles": {"avant": t.version_regles, "apres": version}})
            deployes.append(r.ref)
        e.deployes = deployes
        if deployes or e.reglages:
            t.version_regles = version         # reportée sur chaque nouveau ticket du client (PDIS IV.2.1.w)

    def retour_reglages(db: DbSession, t: Tenant, e: EnvoiRegles, qui: str, now: datetime, etait_recharge: bool,
                        motif: str) -> None:
        """Après un retour arrière : les réglages que l'envoi avait déployés repassent en « validé » et la version du
        jeu de règles du client redevient celle d'avant."""
        for ref in (e.deployes or []):
            r = db.scalars(select(Reglage).where(Reglage.tenant_id == t.id, Reglage.ref == ref)).first()
            if r is None:
                continue
            r = verrouiller_ligne(db, Reglage, r.id)
            if r.statut not in reglages.ACTIFS:
                continue
            avant = r.statut
            r.statut, r.updated_at = "valide", now
            r.deploye_par, r.deploye_at, r.verifie_par, r.verifie_at = None, None, None, None
            evenement(db, r, qui, "statut", {"de": avant, "vers": "valide", "motif": motif, "envoi": e.id})
        if etait_recharge and t.version_regles == f"{e.fichier} {e.sha256[:12]}":
            t.version_regles = e.version_avant

    @app.post("/api/v1/envoi-regles/{client}/{ident}/recharger")
    def recharger_regles(client: str = Path(max_length=16), ident: str = Path(max_length=36),
                         user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Recharge les règles de l'analyse du manager : décision d'un manager, après l'essai. Les réglages validés du
        fichier sont alors déclarés déployés, avec le nom et l'empreinte du fichier comme version."""
        require_role(user, "manager")
        t = le_client(db, user, client)
        if v5.est(t):
            return v5.mettre_en_service(db, user, t, ident)
        raisons = raisons_envoi(db, t)
        if raisons:
            raise HTTPException(409, raisons[0]["texte"])
        liberer_perimes(db, t)
        e = dernier_envoi(db, t, ident, ("depose",))
        cfg = config_ecriture(t)
        prendre(db, e, t)
        s = wazuh_regles.Session(cfg)
        try:
            msg = wazuh_regles.recharger(s)
        except wa.ApiError as exc:
            e.verrou, e.updated_at = None, utcnow()
            audit.record(db, user.username, "reglage.recharge_wazuh", "tenant", t.key, t.id,
                         {"envoi": e.id, "sha256": e.sha256, "erreur": exc.message})
            commit(db)
            raise HTTPException(409 if exc.reason == "droits_rechargement" else 502, exc.message) from exc
        finally:
            s.close()
        now = utcnow()
        t = db.get(Tenant, t.id)
        e.statut, e.message, e.recharge_par, e.recharge_at = "recharge", msg, user.username, now
        declarer_deploye(db, t, e, user.username, now)
        e.verrou, e.updated_at = None, now
        audit.record(db, user.username, "reglage.recharge_wazuh", "tenant", t.key, t.id,
                     {"envoi": e.id, "sha256": e.sha256, "deployes": e.deployes,
                      "avertissements": wazuh_regles.avertissements(msg)})
        commit(db)
        return vue_envoi(e, True)

    @app.post("/api/v1/envoi-regles/{client}/{ident}/annuler")
    def annuler_envoi(client: str = Path(max_length=16), ident: str = Path(max_length=36),
                      user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Retour arrière en un clic : le fichier d'avant l'envoi est remis (ou retiré s'il n'existait pas) ; si l'envoi
        avait été rechargé, les règles sont rechargées et les réglages qu'il avait déployés repassent en « validé »."""
        require_role(user, "manager")
        t = le_client(db, user, client)
        if v5.est(t):
            return v5.annuler(db, user, t, ident)
        liberer_perimes(db, t)
        e = dernier_envoi(db, t, ident, ("depose", "recharge"))
        cfg = config_ecriture(t)          # adresse de l'API retirée depuis l'envoi : 409, rien n'est verrouillé
        prendre(db, e, t)
        etait_recharge, avertissement = e.statut == "recharge", None
        s = wazuh_regles.Session(cfg)
        try:
            wazuh_regles.remettre(s, e.fichier, e.precedent)
            if etait_recharge:
                try:
                    wazuh_regles.recharger(s)
                except wa.ApiError as exc:
                    if exc.reason != "droits_rechargement":
                        raise
                    avertissement = exc.message
        except wa.ApiError as exc:
            e.verrou, e.updated_at = None, utcnow()
            commit(db)
            raise HTTPException(502, exc.message) from exc
        finally:
            s.close()
        now = utcnow()
        t = db.get(Tenant, t.id)
        retour_reglages(db, t, e, user.username, now, etait_recharge,
                        "Retour arrière de l'envoi des rules : fichier précédent remis sur le manager Wazuh.")
        e.statut, e.annule_par, e.annule_at, e.message = "annule", user.username, now, avertissement or e.message
        e.verrou, e.updated_at = None, now
        audit.record(db, user.username, "reglage.retour_wazuh", "tenant", t.key, t.id,
                     {"envoi": e.id, "sha256_retire": e.sha256, "sha256_remis": e.precedent_sha256,
                      "recharge": etait_recharge and not avertissement})
        commit(db)
        return vue_envoi(e, True)

    # ------------------------------------------------------------------ suivi des règles (ADR-0040, lot 7)
    @app.get("/api/v1/reglages/{ref}/verification")
    def verification(ref: str = Path(max_length=40), user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Les 14 jours avant et après la mise en service, sur la règle réglée [PDIS IV.2.1.n]."""
        require_role(user, "analyst", "manager")
        r, _ = charger(user, ref, db)
        return bulletin_regles.verification(db, r, utcnow())

    def periode_bulletin(debut: date | None, fin: date | None) -> tuple[datetime, datetime]:
        """Du premier jour du mois en cours à aujourd'hui par défaut ; `to` inclus ; un an au plus."""
        today = utcnow().date()
        fin = fin or today
        debut = debut or fin.replace(day=1)
        if debut > fin or (fin - debut).days > 366:
            raise HTTPException(422, "Période attendue : début avant la fin, un an au plus.")
        return (datetime(debut.year, debut.month, debut.day, tzinfo=UTC),
                datetime(fin.year, fin.month, fin.day, tzinfo=UTC) + timedelta(days=1))

    def le_client(db: DbSession, user: User, client: str) -> Tenant:
        (tid, _), = perimetre(user, client).items()
        return db.get(Tenant, tid)

    @app.get("/api/v1/bulletin-regles/{client}")
    def bulletin(client: str = Path(max_length=16), debut: date | None = Query(default=None, alias="from"),
                 fin: date | None = Query(default=None, alias="to"), user: User = Depends(current_user),
                 db: DbSession = Depends(get_db)):
        """Bulletin d'état des règles du client : règles créées, modifiées ou retirées sur la période, avec leur motif ;
        règles vues pour la première fois ; réglages en service et en cours [PDIS IV.2.1.j, k ; IV.5.1.e, f]."""
        require_role(user, "analyst", "manager")
        t = le_client(db, user, client)
        s, e = periode_bulletin(debut, fin)
        return bulletin_regles.bulletin(db, t, s, e, utcnow())

    @app.get("/api/v1/bulletin-regles/{client}/pdf", dependencies=[Depends(ctx.compter_export)])
    def bulletin_pdf(client: str = Path(max_length=16), debut: date | None = Query(default=None, alias="from"),
                     fin: date | None = Query(default=None, alias="to"), user: User = Depends(current_user),
                     db: DbSession = Depends(get_db)):
        """Bulletin à remettre au client, marqué TLP:AMBER ; chaque production est inscrite au journal d'audit avec
        l'empreinte du document remis [PDIS IV.2.1.k, l]."""
        require_role(user, "analyst", "manager")
        t = le_client(db, user, client)
        s, e = periode_bulletin(debut, fin)
        b = bulletin_regles.bulletin(db, t, s, e, utcnow())
        contenu = bulletin_regles.pdf(b)
        empreinte = hashlib.sha256(contenu).hexdigest()
        du, au = s.date().isoformat(), (e - timedelta(days=1)).date().isoformat()
        audit.record(db, user.username, "reglage.bulletin", "tenant", t.key, t.id,
                     {"from": du, "to": au, "sha256": empreinte, "changements": len(b["changements"])})
        commit(db)
        return Response(contenu, media_type="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="bulletin-regles-{t.key}-{du}_{au}.pdf"',
            "Cache-Control": "no-store", "X-Keryx-SHA256": empreinte})

    @app.get("/api/v1/registre-regles/{client}")
    def registre_regles(client: str = Path(max_length=16), format: Literal["json", "csv"] = "json",
                        user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Registre des règles du client : règles vues et réglages, mis en service ou retirés, jamais effacés
        [PDIS IV.2.1.i]. Chaque export est inscrit au journal d'audit."""
        require_role(user, "analyst", "manager")
        if format == "csv":
            ctx.compter_export(user, db)
        t = le_client(db, user, client)
        lignes = bulletin_regles.registre(db, t, utcnow())
        audit.record(db, user.username, "reglage.export_registre", "tenant", t.key, t.id,
                     {"format": format, "lignes": len(lignes)})
        commit(db)
        if format == "json":
            return {"client": t.key, "genere_le": rfc3339(utcnow()), "colonnes": bulletin_regles.REGISTRE_COLONNES,
                    "items": lignes}
        from .routes_reports import csv_cell
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\r\n")
        w.writerow(bulletin_regles.REGISTRE_COLONNES)
        for x in lignes:
            w.writerow([csv_cell(x[c]) for c in bulletin_regles.REGISTRE_COLONNES])
        return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers={
            "Content-Disposition": f'attachment; filename="registre-regles-{t.key}.csv"', "Cache-Control": "no-store"})

    # ------------------------------------------------------------------ exception appliquée par Keryx (lot 6)
    def charger_ecartee(user: User, ident: str, db: DbSession) -> AlerteEcartee:
        e = db.get(AlerteEcartee, ident)
        if e is None or e.tenant_id not in {t.id for t in user.tenants}:
            raise HTTPException(404, "Alerte écartée inconnue.")
        return e

    def apercu(e: AlerteEcartee, refs: dict) -> dict:
        try:
            a = json.loads(e.payload)
        except ValueError:      # pragma: no cover - payload toujours écrit par l'ingestion
            a = {}
        data = a.get("data") if isinstance(a.get("data"), dict) else {}
        return {"id": e.id, "recue_le": rfc3339(e.received_at), "agent": e.agent_name, "criticite": e.criticite,
                "srcip": str(data.get("srcip"))[:64] if data.get("srcip") is not None else None,
                "extrait": str(a.get("full_log") or "")[:300], "sha256": e.sha256, "wazuh_id": e.wazuh_id,
                "ticket": refs.get(e.ticket_id), "ticket_par": e.ticket_par}

    @app.get("/api/v1/reglages/{ref}/ecartees")
    def lister_ecartees(ref: str = Path(max_length=40), limit: int = Query(default=ECARTEES_PAGE, ge=1, le=200),
                        offset: int = Query(default=0, ge=0), user: User = Depends(current_user),
                        db: DbSession = Depends(get_db)):
        """Alertes écartées par le réglage, les plus récentes d'abord [PDIS IV.2.1.aa : rien n'est supprimé sans trace]."""
        require_role(user, "analyst", "manager")
        r, _ = charger(user, ref, db)
        cond = AlerteEcartee.reglage_id == r.id
        items = db.scalars(select(AlerteEcartee).where(cond).order_by(AlerteEcartee.received_at.desc(),
                                                                      AlerteEcartee.id).limit(limit).offset(offset)).all()
        ids = [e.ticket_id for e in items if e.ticket_id]
        refs = dict(db.execute(select(Ticket.id, Ticket.ref).where(Ticket.id.in_(ids))).all()) if ids else {}
        return {"total": db.scalar(select(func.count()).select_from(AlerteEcartee).where(cond)),
                "items": [apercu(e, refs) for e in items]}

    @app.get("/api/v1/alertes-ecartees/{ident}")
    def lire_ecartee(ident: str = Path(max_length=36), user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        e = charger_ecartee(user, ident, db)
        return {**apercu(e, {}), "alerte": json.loads(e.payload)}

    @app.post("/api/v1/alertes-ecartees/{ident}/ticket", status_code=201)
    def ticket_depuis_ecartee(ident: str = Path(max_length=36), user: User = Depends(current_user),
                              db: DbSession = Depends(get_db)):
        """L'équipe juge qu'une alerte écartée mérite un ticket : elle repasse par l'ingestion, sans les exceptions de
        Keryx (dédoublonnage, criticité, notifications comme une alerte reçue)."""
        require_role(user, "analyst", "manager")
        e = charger_ecartee(user, ident, db)
        if e.ticket_id:
            raise HTTPException(409, "Un ticket a déjà été ouvert pour cette alerte.")
        tenant = db.get(Tenant, e.tenant_id)
        try:
            res = ingest_alert(db, settings, tenant, json.loads(e.payload), actor=user.username, exceptions=False)
        except AlertRejected as exc:      # pragma: no cover - l'alerte a déjà passé l'ingestion
            db.rollback()
            raise HTTPException(422, str(exc)) from exc
        e = verrouiller_ligne(db, AlerteEcartee, e.id)
        if res.ticket is None or e.ticket_id:
            db.rollback()
            raise HTTPException(409, "Un ticket a déjà été ouvert pour cette alerte.")
        e.ticket_id, e.ticket_par = res.ticket.id, user.username
        evenement(db, db.get(Reglage, e.reglage_id), user.username, "alerte_ticket",
                  {"ticket": res.ticket.ref, "alert_sha256": e.sha256})
        notif_ids = immediat(settings, [n.id for n in res.notifications if n.status in ("en_attente", "sans_destinataire")])
        commit(db)
        return JSONResponse({"ticket": res.ticket.ref, "status": res.status}, status_code=201,
                            background=BackgroundTask(send_pending, ctx.SessionLocal, settings, notif_ids) if notif_ids else None)

    @app.post("/api/v1/reglages/{ref}/prolonger")
    def prolonger(body: ProlongerIn, ref: str = Path(max_length=40), user: User = Depends(current_user),
                  db: DbSession = Depends(get_db)):
        """Renouvelle une exception appliquée par Keryx (manager, motif) : nouvelle fin à 90 jours au plus d'aujourd'hui."""
        require_role(user, "manager")
        r, tenant = charger(user, ref, db, verrou=True)
        if r.application != "keryx" or r.statut not in reglages.ACTIFS:
            raise HTTPException(409, "Seule une exception appliquée par Keryx, déployée ou vérifiée, se prolonge.")
        now = utcnow()
        avant = r.fin_at
        r.fin_at, r.updated_at = now + timedelta(days=body.jours), now
        evenement(db, r, user.username, "prolongation", {"fin_avant": rfc3339(avant) if avant else None,
                                                         "fin": rfc3339(r.fin_at), "motif": body.motif.strip()})
        commit(db)
        return vue_complete(db, r, tenant)

    # ------------------------------------------------------------------ règle Wazuh 4.x générée (ADR-0040, lot 5)
    def raison(msg: dict | None) -> dict:
        return {"raison": msg["texte"] if msg else None, "raison_i18n": msg}

    # Client en Wazuh 5 (version du manager relevée par le parc) : mêmes routes, générateur Sigma et API Content
    # Manager (routes_regles5.py, complément du 23/12/2026 de l'ADR-0040).
    v5 = routes_regles5.creer(ctx, SimpleNamespace(
        raison=raison, prendre=prendre, liberer_perimes=liberer_perimes, envois_de=envois_de, dernier_envoi=dernier_envoi,
        declarer_deploye=declarer_deploye, retour_reglages=retour_reglages, vue_envoi=vue_envoi, REJEU_FENETRE=REJEU_FENETRE))

    def catalogue_de(db: DbSession, t: Tenant, rule_ids: set) -> dict:
        ids = {x for x in rule_ids if x}
        if not ids:
            return {}
        return {x.rule_id: x for x in db.scalars(select(RegleClient).where(RegleClient.tenant_id == t.id,
                                                                            RegleClient.rule_id.in_(ids)))}

    def generer(r: Reglage, numero: int, partage: str | None, agents: set, cat: RegleClient | None):
        try:
            return wazuh_xml.regle(r, numero=numero, partage=partage is not None, agents_client=agents,
                                   description=cat.description if cat else None,
                                   groupes=list(cat.groupes or []) if cat else None), None
        except wazuh_xml.NonGenerable as exc:
            return None, exc.message

    @app.get("/api/v1/reglages/{ref}/wazuh")
    def regle_wazuh(ref: str = Path(max_length=40), user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Règle Wazuh 4.x du réglage, telle qu'elle figurera dans le fichier du client. Avant la validation, le numéro
        est provisoire (le prochain libre)."""
        require_role(user, "analyst", "manager")
        r, tenant = charger(user, ref, db)
        t = db.get(Tenant, tenant.id)
        if v5.est(t):
            return v5.apercu(db, user, r, t)
        base = {"format": wazuh_xml.FORMAT, "fichier": wazuh_xml.nom_fichier(t.key),
                "dans_fichier": r.statut in wazuh_xml.STATUTS_FICHIER, "numero": r.numero_wazuh,
                "provisoire": r.numero_wazuh is None, "xml": None, "avertissements": [], "partage": None}
        if r.application != "wazuh_manuel":
            return {**base, "dans_fichier": False, "disponible": False, "generable": False,
                    **raison(wazuh_xml.message("Exception appliquée par Keryx à l'ingestion : aucune rule Wazuh."))}
        partage = reglages.manager_partage(db, t)
        numero = r.numero_wazuh
        if numero is None:
            try:
                numero = reglages.numero_suivant(db)
            except reglages.PlageEpuisee as exc:
                return {**base, "disponible": True, "generable": False, **raison(wazuh_xml.message(str(exc))),
                        "partage": partage}
        g, msg = generer(r, numero, partage, reglages.agents_client(db, t),
                            catalogue_de(db, t, {r.rule_id}).get(r.rule_id))
        return {**base, "disponible": True, "generable": g is not None, **raison(msg), "partage": partage,
                "numero": numero if r.type in reglages.TYPES_NUMEROTES else None,
                "xml": g.xml() if g else None, "avertissements": g.avertissements if g else []}

    def construire(db: DbSession, user: User, client: str):
        """Fichier `keryx_<CLE>.xml` du client : règles des réglages validés, déployés ou vérifiés."""
        (tid, _), = perimetre(user, client).items()
        t = db.get(Tenant, tid)
        if v5.est(t):
            return t, v5.construire(db, user, t)[0], False
        partage = reglages.manager_partage(db, t)
        agents = reglages.agents_client(db, t)
        items = db.scalars(select(Reglage).where(Reglage.tenant_id == t.id, Reglage.application == "wazuh_manuel",
                                                 Reglage.statut.in_(wazuh_xml.STATUTS_FICHIER)).order_by(Reglage.seq)).all()
        cat = catalogue_de(db, t, {r.rule_id for r in items})
        inclus, exclus, regles_ok, attribues = [], [], [], False
        for r in items:
            if r.numero_wazuh is None and r.type in reglages.TYPES_NUMEROTES:
                # Réglage validé avant le générateur : numéro attribué au premier export, inscrit à son historique.
                try:
                    n = reglages.attribuer_numero(db, r)
                except reglages.PlageEpuisee as exc:
                    raise HTTPException(409, str(exc)) from exc
                reglages.evenement(db, r, user.username, "numero_wazuh", {"numero_wazuh": n})
                attribues = True
            ligne = {"ref": r.ref, "type": r.type, "statut": r.statut, "rule_id": r.rule_id, "numero": r.numero_wazuh}
            g, msg = (generer(r, r.numero_wazuh, partage, agents, cat.get(r.rule_id)) if r.numero_wazuh
                      else (None, wazuh_xml.message(wazuh_xml.A_LA_MAIN)))
            if g is None:
                exclus.append({**ligne, **raison(msg)})
            else:
                inclus.append({**ligne, "avertissements": g.avertissements})
                regles_ok.append((r.ref, g))
        contenu, sha = wazuh_xml.fichier(t.key, regles_ok)
        nom = wazuh_xml.nom_fichier(t.key)
        vue = {"client": t.key, "format": wazuh_xml.FORMAT, "nom": nom, "contenu": contenu, "sha256": sha,
               "version_suggeree": f"{nom} {sha[:12]}", "partage": partage, "version_wazuh": t.wazuh_manager_version,
               "dedie_declare": bool(t.wazuh_manager_dedie), "inclus": inclus, "exclus": exclus}
        return t, vue, attribues

    @app.get("/api/v1/fichier-regles/{client}")
    def fichier_regles(client: str = Path(max_length=16), user: User = Depends(current_user),
                       db: DbSession = Depends(get_db)):
        """Aperçu du fichier de règles Wazuh du client, avec les réglages inclus et ceux qui ne se génèrent pas."""
        require_role(user, "analyst", "manager")
        _, vue, attribues = construire(db, user, client)
        if attribues:
            commit(db)
        return vue

    @app.get("/api/v1/fichier-regles/{client}/telecharger")
    def telecharger_regles(client: str = Path(max_length=16), user: User = Depends(current_user),
                           db: DbSession = Depends(get_db)):
        """Fichier à déposer dans etc/rules du manager. Chaque téléchargement est inscrit au journal d'audit avec son
        empreinte, ce qui relie la version déclarée au déploiement au contenu déposé [PDIS IV.2.1.i, n]."""
        require_role(user, "analyst", "manager")
        t, vue, _ = construire(db, user, client)
        if vue["format"] == wazuh_sigma.FORMAT and not vue["contenu"]:
            raise HTTPException(409, "Aucune rule à modifier dans Wazuh pour ce client : il n'y a pas de fichier.")
        audit.record(db, user.username, "reglage.export_wazuh", "tenant", t.key, t.id,
                     {"fichier": vue["nom"], "format": vue["format"], "sha256": vue["sha256"], "reglages": [x["ref"] for x in vue["inclus"]],
                      "exclus": [x["ref"] for x in vue["exclus"]], "partage": vue["partage"] is not None})
        commit(db)
        media = "application/json" if vue["format"] == wazuh_sigma.FORMAT else "application/xml"
        return Response(vue["contenu"], media_type=media, headers={
            "Content-Disposition": f'attachment; filename="{vue["nom"]}"', "X-Keryx-SHA256": vue["sha256"],
            "Cache-Control": "no-store"})

    @app.get("/api/v1/reglages")
    def lister_reglages(client: str | None = Query(default=None, max_length=16),
                        statut: str | None = Query(default=None, max_length=120),
                        rule_id: str | None = Query(default=None, pattern=r"^[A-Za-z0-9_.-]{1,64}$"),
                        limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
                        user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Réglages des clients de l'équipe, les plus récemment modifiés d'abord (une requête par colonne du Kanban)."""
        require_role(user, "analyst", "manager")
        tenants = perimetre(user, client)
        cond = [Reglage.tenant_id.in_(list(tenants))]
        if statut:
            voulus = [s for s in statut.split(",") if s]
            if any(s not in reglages.STATUTS for s in voulus):
                raise HTTPException(422, f"Statut attendu parmi : {', '.join(reglages.STATUTS)}.")
            cond.append(Reglage.statut.in_(voulus))
        if rule_id:
            cond.append(Reglage.rule_id == rule_id)
        total = db.scalar(select(func.count()).select_from(Reglage).where(*cond))
        items = db.scalars(select(Reglage).where(*cond).order_by(Reglage.updated_at.desc(), Reglage.seq.desc())
                           .limit(limit).offset(offset)).all()
        nb = dict(db.execute(select(ReglagePreuve.reglage_id, func.count()).where(
            ReglagePreuve.reglage_id.in_([r.id for r in items])).group_by(ReglagePreuve.reglage_id)).all()) if items else {}
        desc = descriptions(db, items)
        ec = dict(db.execute(select(AlerteEcartee.reglage_id, func.count()).where(
            AlerteEcartee.reglage_id.in_([r.id for r in items])).group_by(AlerteEcartee.reglage_id)).all()) if items else {}
        return {"total": total, "items": [resume(r, tenants[r.tenant_id], desc.get((r.tenant_id, r.rule_id)),
                                                 nb.get(r.id, 0), ec.get(r.id, 0)) for r in items]}

    @app.post("/api/v1/reglages", status_code=201)
    def creer_reglage(body: ReglageIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        """Ouvre un réglage « à examiner » sur une règle connue du client (ou une nouvelle règle)."""
        require_role(user, "analyst", "manager")
        (tid, tenant), = perimetre(user, body.client).items()
        if body.type != "nouvelle_regle":
            if not body.rule_id:
                raise HTTPException(422, "Indiquer la rule à régler.")
            if db.scalars(select(RegleClient.id).where(RegleClient.tenant_id == tid,
                                                       RegleClient.rule_id == body.rule_id)).first() is None \
                    and not (v5.est(db.get(Tenant, tid)) and v5.regle_connue(db.get(Tenant, tid), body.rule_id)):
                # Client en Wazuh 5 : une règle de son indexeur est connue même sans ticket (complément du 23/12/2026).
                raise HTTPException(422, "Rule inconnue pour ce client : elle doit avoir déjà produit une alerte.")
        if body.application == "keryx" and body.type != "exception":
            raise HTTPException(422, KERYX_EXCEPTION)
        tickets = preuves_valides(db, tenant, body.rule_id, body.tickets)
        demande = body.demande_client_at or (utcnow() if body.origine == "demande_client" else None)
        r = reglages.nouveau(db, tenant, rule_id=body.rule_id, type=body.type, origine=body.origine,
                             motif=body.motif.strip(), definition=body.definition.model_dump(exclude_none=True),
                             cree_par=user.username, tickets=tickets, application=body.application,
                             demande_client_at=demande)
        commit(db)
        return vue_complete(db, r, tenant)

    @app.get("/api/v1/reglages/{ref}")
    def lire_reglage(ref: str = Path(max_length=40), user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        r, tenant = charger(user, ref, db)
        return vue_complete(db, r, tenant)

    @app.patch("/api/v1/reglages/{ref}")
    def modifier_reglage(body: ReglagePatch, ref: str = Path(max_length=40), user: User = Depends(current_user),
                         db: DbSession = Depends(get_db)):
        """Modifie un réglage encore « à examiner » (un réglage proposé est d'abord renvoyé par un manager)."""
        require_role(user, "analyst", "manager")
        r, tenant = charger(user, ref, db, verrou=True)
        if r.statut != "a_examiner":
            raise HTTPException(409, "Seul un tuning « à examiner » se modifie ; un tuning proposé doit d'abord être renvoyé.")
        changes = {}
        if (body.application or r.application) == "keryx" and (body.type or r.type) != "exception":
            raise HTTPException(422, KERYX_EXCEPTION)
        for champ in ("type", "application", "origine", "motif", "demande_client_at"):
            v = getattr(body, champ)
            if v is not None:
                v = v.strip() if isinstance(v, str) else v
                if v != getattr(r, champ):
                    setattr(r, champ, v)
                    changes[champ] = v if champ != "demande_client_at" else rfc3339(as_utc(v))
        if body.definition is not None:
            d = body.definition.model_dump(exclude_none=True)
            if d != (r.definition or {}):
                r.definition = d
                changes["definition"] = d
        if changes:
            r.updated_at = utcnow()
            evenement(db, r, user.username, "update", changes)
            commit(db)
        return vue_complete(db, r, tenant)

    @app.post("/api/v1/reglages/{ref}/statut")
    def changer_statut(body: StatutIn, ref: str = Path(max_length=40), user: User = Depends(current_user),
                       db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        r, tenant = charger(user, ref, db, verrou=True)
        refus = reglages.controle_transition(r, body.statut, user, body.motif, body.version_regles, body.fin_jours)
        if refus:
            raise HTTPException(409, refus)
        avant, now, qui = r.statut, utcnow(), user.username
        details: dict = {"de": avant, "vers": body.statut}
        if body.motif and body.motif.strip():
            details["motif"] = body.motif.strip()
        if body.statut == "propose":
            r.propose_par, r.propose_at = qui, now
        elif body.statut == "valide" and avant == "propose":
            r.valide_par, r.valide_at = qui, now
            try:
                numero = reglages.attribuer_numero(db, r)
            except reglages.PlageEpuisee as exc:
                raise HTTPException(409, str(exc)) from exc
            if numero:
                details["numero_wazuh"] = numero
        elif body.statut == "valide":            # retrait d'un réglage déployé ou vérifié
            r.deploye_par, r.deploye_at, r.verifie_par, r.verifie_at = None, None, None, None
            if r.application == "keryx":
                details["fin_avant"] = rfc3339(r.fin_at) if r.fin_at else None
                r.fin_at = None                  # l'exception cesse aussitôt
        elif body.statut == "a_examiner":        # renvoi : la proposition est à refaire
            r.propose_par, r.propose_at = None, None
        elif body.statut == "deploye":
            r.deploye_par, r.deploye_at = qui, now
            if r.application == "wazuh_manuel":
                version = body.version_regles.strip()
                r.version_regles = version
                t = db.get(Tenant, tenant.id)
                details["version_regles"] = {"avant": t.version_regles, "apres": version}
                # La version déclarée devient celle du client : chaque nouveau ticket la porte (PDIS IV.2.1.w).
                t.version_regles = version
            elif r.application == "keryx":
                # Exception appliquée par Keryx : en service jusqu'à la fin choisie, 90 jours au plus.
                r.fin_at = now + timedelta(days=body.fin_jours)
                details["fin"] = rfc3339(r.fin_at)
        elif body.statut == "verifie":
            r.verifie_par, r.verifie_at = qui, now
            # Comparaison avant et après gardée à l'historique, telle que vue par le manager qui déclare vérifié.
            details["verification"] = bulletin_regles.resume_verification(bulletin_regles.verification(db, r, now))
        elif body.statut == "abandonne":
            r.clos_par, r.clos_at = qui, now
        r.statut, r.updated_at = body.statut, now
        evenement(db, r, qui, "statut", details)
        commit(db)
        return vue_complete(db, r, tenant)

    @app.post("/api/v1/reglages/{ref}/preuves")
    def ajouter_preuves(body: PreuvesIn, ref: str = Path(max_length=40), user: User = Depends(current_user),
                        db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        r, tenant = charger(user, ref, db, verrou=True)
        if r.statut in reglages.TERMINAUX:
            raise HTTPException(409, "Tuning clos : les preuves ne changent plus.")
        if body.faux_positifs == bool(body.tickets):
            raise HTTPException(422, "Indiquer soit des tickets, soit tous les false positives de la rule.")
        if body.faux_positifs:
            nouveaux = db.scalars(select(Ticket).where(*faux_positifs_non_cites(r))
                                  .order_by(Ticket.created_at.desc(), Ticket.id).limit(PREUVES_LOT_MAX)).all() if r.rule_id else []
        else:
            deja = set(db.scalars(select(ReglagePreuve.ticket_id).where(ReglagePreuve.reglage_id == r.id)))
            nouveaux = [t for t in preuves_valides(db, tenant, r.rule_id, body.tickets) if t.id not in deja]
        for t in nouveaux:
            db.add(ReglagePreuve(reglage_id=r.id, ticket_id=t.id, ajoute_par=user.username))
        if nouveaux:
            r.updated_at = utcnow()
            evenement(db, r, user.username, "preuve_ajout", {"tickets": [t.ref for t in nouveaux]})
            commit(db)
        return vue_complete(db, r, tenant)

    @app.delete("/api/v1/reglages/{ref}/preuves/{ticket}")
    def retirer_preuve(ref: str = Path(max_length=40), ticket: str = Path(pattern=REF_TICKET),
                       user: User = Depends(current_user), db: DbSession = Depends(get_db)):
        require_role(user, "analyst", "manager")
        r, tenant = charger(user, ref, db, verrou=True)
        if r.statut in reglages.TERMINAUX:
            raise HTTPException(409, "Tuning clos : les preuves ne changent plus.")
        p = db.execute(select(ReglagePreuve).join(Ticket, Ticket.id == ReglagePreuve.ticket_id).where(
            ReglagePreuve.reglage_id == r.id, Ticket.ref == ticket)).scalars().first()
        if p is None:
            raise HTTPException(404, "Ce ticket n'est pas une preuve de ce tuning.")
        db.delete(p)
        r.updated_at = utcnow()
        evenement(db, r, user.username, "preuve_retrait", {"ticket": ticket})
        commit(db)
        return vue_complete(db, r, tenant)
