"""Suivi des règles de détection (ADR-0040, lot 7) : vérification d'un réglage avant et après son déploiement, bulletin
d'état des règles d'un client, registre exportable et indicateurs de PDIS IV.5.1.e, f.

Tout se lit dans les tables du réglage et des tickets : l'historique des réglages (`reglage_events`) donne les dates
d'introduction et de retrait, le catalogue (`regles_client`) les règles vues chez le client. Rien n'est supprimé : un
réglage retiré reste au registre avec sa date de retrait [PDIS IV.2.1.i].
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from .ids import as_utc, rfc3339
from .models import AlerteEcartee, RawAlert, Reglage, ReglageEvent, RegleClient, Tenant, Ticket
from .regles import VRAIS_POSITIFS
from .reglages import ACTIFS, correspond

VERIF_J = 14                  # fenêtres comparées avant et après le déploiement (ADR-0040, point 3)
VERIF_ALERTES_MAX = 5000      # alertes brutes relues par fenêtre pour compter celles que vise le réglage
EN_COURS = ("a_examiner", "propose", "valide")
# Effet d'un réglage sur la règle, au sens du bulletin (règles créées, modifiées, retirées) [PDIS IV.2.1.j].
EFFET_INTRO = {"nouvelle_regle": "creee", "desactivation": "retiree"}
EFFET_RETRAIT = {"nouvelle_regle": "retiree", "desactivation": "retablie"}
COMPTE = {"creee": "creees", "modifiee": "modifiees", "retiree": "retirees", "retablie": "modifiees"}


# ---------------------------------------------------------------- vérification avant et après (point 3)
def _fenetre(db: DbSession, r: Reglage, debut: datetime, fin: datetime) -> dict:
    tickets = db.execute(select(Ticket.verdict).where(
        Ticket.tenant_id == r.tenant_id, Ticket.rule_id == r.rule_id, Ticket.created_at >= debut,
        Ticket.created_at < fin)).scalars().all()
    payloads = db.scalars(select(RawAlert.payload).join(Ticket, RawAlert.ticket_id == Ticket.id).where(
        Ticket.tenant_id == r.tenant_id, Ticket.rule_id == r.rule_id, RawAlert.received_at >= debut,
        RawAlert.received_at < fin).limit(VERIF_ALERTES_MAX + 1)).all()
    ecartees = db.scalar(select(func.count()).select_from(AlerteEcartee).where(
        AlerteEcartee.reglage_id == r.id, AlerteEcartee.received_at >= debut, AlerteEcartee.received_at < fin)) or 0
    visees = None
    if r.type == "exception":
        visees = 0
        for p in payloads[:VERIF_ALERTES_MAX]:
            try:
                visees += correspond(r, json.loads(p))
            except (ValueError, TypeError):
                continue
    jours = max((fin - debut).total_seconds() / 86400, 0)
    return {"debut": rfc3339(debut), "fin": rfc3339(fin), "jours": round(jours, 1),
            "alertes": len(payloads[:VERIF_ALERTES_MAX]), "alertes_tronquees": len(payloads) > VERIF_ALERTES_MAX,
            "alertes_visees": visees, "alertes_ecartees": ecartees, "tickets": len(tickets),
            "faux_positifs": sum(v == "faux_positif" for v in tickets),
            "vrais_positifs": sum(v in VRAIS_POSITIFS for v in tickets),
            "non_qualifies": sum(v is None for v in tickets),
            "tickets_par_jour": round(len(tickets) / jours, 2) if jours >= 1 else None}


def verification(db: DbSession, r: Reglage, now: datetime) -> dict:
    """Comparaison des 14 jours qui précèdent le déploiement en service et de ceux qui le suivent (ou de ce qui en est
    écoulé). Les alertes « visées » sont celles qui répondent aux conditions de l'exception : après un réglage réussi,
    elles ne créent plus de ticket (règle Wazuh) ou sont écartées (exception de Keryx)."""
    if r.statut not in ACTIFS or r.deploye_at is None:
        return {"applicable": False, "raison": "Le réglage n'est pas en service."}
    if not r.rule_id:
        return {"applicable": False, "raison": "Nouvelle règle : rien à comparer avant son déploiement."}
    d = as_utc(r.deploye_at)
    fin = min(d + timedelta(days=VERIF_J), now)
    apres = _fenetre(db, r, d, fin)
    return {"applicable": True, "jours": VERIF_J, "deploye_at": rfc3339(d), "complet": fin - d >= timedelta(days=VERIF_J),
            "avant": _fenetre(db, r, d - timedelta(days=VERIF_J), d), "apres": apres}


def resume_verification(v: dict) -> dict:
    """Ce que garde l'historique quand un manager déclare le réglage vérifié."""
    if not v.get("applicable"):
        return {"applicable": False}
    garde = ("jours", "alertes", "alertes_visees", "alertes_ecartees", "tickets", "faux_positifs", "vrais_positifs")
    return {"complet": v["complet"], "avant": {k: v["avant"][k] for k in garde}, "apres": {k: v["apres"][k] for k in garde}}


# ---------------------------------------------------------------- changements de règles (bulletin, indicateurs)
def _statuts(db: DbSession, ids: list[str]) -> dict[str, list[ReglageEvent]]:
    out: dict[str, list[ReglageEvent]] = {}
    if ids:
        for e in db.scalars(select(ReglageEvent).where(ReglageEvent.reglage_id.in_(ids), ReglageEvent.action.in_(
                ("statut", "prolongation"))).order_by(ReglageEvent.created_at, ReglageEvent.id)):
            out.setdefault(e.reglage_id, []).append(e)
    return out


def _periodes(r: Reglage, events: list[ReglageEvent], now: datetime) -> list[dict]:
    """Périodes de mise en service d'un réglage : déploiement, puis retrait (retour en « validé ») ou fin d'une exception
    de Keryx. Un réglage peut être redéployé après un retrait : une période par déploiement."""
    periodes: list[dict] = []
    for e in events:
        d = e.details or {}
        if e.action == "statut" and d.get("vers") == "deploye":
            periodes.append({"debut": as_utc(e.created_at), "par": e.actor, "fin": None, "fin_motif": None,
                             "retire_par": None, "expire": None, "version": (d.get("version_regles") or {}).get("apres")})
        elif e.action == "statut" and d.get("de") in ACTIFS and d.get("vers") == "valide" and periodes:
            periodes[-1].update(fin=as_utc(e.created_at), fin_motif=d.get("motif"), retire_par=e.actor)
    if periodes and periodes[-1]["fin"] is None and r.application == "keryx" and r.fin_at is not None \
            and as_utc(r.fin_at) <= now:
        periodes[-1].update(fin=as_utc(r.fin_at), expire=True, fin_motif="Fin de l'exception appliquée par Keryx.")
    return periodes


def changements(db: DbSession, tenants: dict[str, Tenant], debut: datetime, fin: datetime, now: datetime) -> list[dict]:
    """Règles créées, modifiées ou retirées par un réglage sur [debut, fin[, avec le motif : mise en service et retrait
    de chaque réglage [PDIS IV.2.1.j, IV.5.1.e]."""
    if not tenants:
        return []
    regs = db.scalars(select(Reglage).where(Reglage.tenant_id.in_(list(tenants)))).all()
    evs = _statuts(db, [r.id for r in regs])
    desc = dict(((rc.tenant_id, rc.rule_id), rc.description) for rc in db.scalars(
        select(RegleClient).where(RegleClient.tenant_id.in_(list(tenants)))))
    out = []
    for r in regs:
        base = {"client": tenants[r.tenant_id].key, "reglage": r.ref, "regle": r.rule_id,
                "description": desc.get((r.tenant_id, r.rule_id)) or (r.definition or {}).get("description"),
                "type": r.type, "application": r.application, "origine": r.origine}
        for p in _periodes(r, evs.get(r.id, []), now):
            if debut <= p["debut"] < fin:
                out.append({**base, "date": rfc3339(p["debut"]), "evenement": "mise_en_service", "par": p["par"],
                            "effet": EFFET_INTRO.get(r.type, "modifiee"), "motif": r.motif,
                            "delai_demande_j": round((p["debut"] - as_utc(r.demande_client_at)).total_seconds() / 86400, 1)
                            if r.origine == "demande_client" and r.demande_client_at else None})
            if p["fin"] is not None and debut <= p["fin"] < fin:
                out.append({**base, "date": rfc3339(p["fin"]), "evenement": "expiration" if p["expire"] else "retrait",
                            "par": p["retire_par"] or "keryx", "effet": EFFET_RETRAIT.get(r.type, "modifiee"),
                            "motif": p["fin_motif"], "delai_demande_j": None})
    out.sort(key=lambda x: (x["date"], x["reglage"]))
    return out


def comptes(items: list[dict]) -> dict:
    c = Counter(COMPTE[x["effet"]] for x in items)
    o = Counter((x["origine"], COMPTE[x["effet"]]) for x in items)
    origines = sorted({x["origine"] for x in items})
    return {"creees": c["creees"], "modifiees": c["modifiees"], "retirees": c["retirees"],
            "par_origine": {k: {n: o[(k, n)] for n in ("creees", "modifiees", "retirees")} for k in origines}}


def _moyenne(v: list[float]) -> float | None:
    return round(sum(v) / len(v), 1) if v else None


# ---------------------------------------------------------------- bulletin d'état des règles (IV.2.1.j, k, l)
def bulletin(db: DbSession, tenant: Tenant, debut: datetime, fin: datetime, now: datetime) -> dict:
    tenants = {tenant.id: tenant}
    ch = changements(db, tenants, debut, fin, now)
    regs = db.scalars(select(Reglage).where(Reglage.tenant_id == tenant.id).order_by(Reglage.seq)).all()
    desc = dict(db.execute(select(RegleClient.rule_id, RegleClient.description).where(
        RegleClient.tenant_id == tenant.id)).all())
    nouvelles = db.scalars(select(RegleClient).where(RegleClient.tenant_id == tenant.id, RegleClient.premiere_vue_at >= debut,
                                                     RegleClient.premiere_vue_at < fin).order_by(RegleClient.premiere_vue_at)).all()
    top = db.execute(select(Ticket.rule_id, func.count(RawAlert.id)).join(RawAlert, RawAlert.ticket_id == Ticket.id).where(
        RawAlert.tenant_id == tenant.id, RawAlert.received_at >= debut, RawAlert.received_at < fin).group_by(
        Ticket.rule_id).order_by(func.count(RawAlert.id).desc(), Ticket.rule_id).limit(20)).all()
    ecartees = dict(db.execute(select(AlerteEcartee.reglage_id, func.count()).where(
        AlerteEcartee.tenant_id == tenant.id, AlerteEcartee.received_at >= debut, AlerteEcartee.received_at < fin)
        .group_by(AlerteEcartee.reglage_id)).all())
    en_service = [r for r in regs if r.statut in ACTIFS and not (r.application == "keryx" and (
        r.fin_at is None or as_utc(r.fin_at) <= now))]
    delais = [x["delai_demande_j"] for x in ch if x["delai_demande_j"] is not None]
    return {
        "client": {"key": tenant.key, "name": tenant.name},
        "periode": {"debut": rfc3339(debut), "fin": rfc3339(fin)},
        "genere_le": rfc3339(now),
        "version_regles": tenant.version_regles,
        "resume": {"regles_connues": db.scalar(select(func.count()).select_from(RegleClient).where(
                       RegleClient.tenant_id == tenant.id)) or 0,
                   "regles_vues": db.scalar(select(func.count()).select_from(RegleClient).where(
                       RegleClient.tenant_id == tenant.id, RegleClient.derniere_vue_at >= debut)) or 0,
                   "nouvelles_regles": len(nouvelles), "reglages_en_service": len(en_service),
                   "reglages_en_cours": sum(r.statut in EN_COURS for r in regs),
                   "delai_demande_client_j": _moyenne(delais), **comptes(ch)},
        "changements": ch,
        "nouvelles_regles": [{"regle": n.rule_id, "description": n.description, "niveau": n.niveau,
                              "premiere_vue_at": rfc3339(n.premiere_vue_at)} for n in nouvelles],
        "en_service": [{"reglage": r.ref, "regle": r.rule_id, "description": desc.get(r.rule_id), "type": r.type,
                        "application": r.application, "statut": r.statut, "depuis": rfc3339(r.deploye_at),
                        "fin": rfc3339(r.fin_at) if r.fin_at else None, "alertes_ecartees": ecartees.get(r.id, 0)}
                       for r in en_service],
        "en_cours": [{"reglage": r.ref, "regle": r.rule_id, "type": r.type, "statut": r.statut, "origine": r.origine,
                      "cree_le": rfc3339(r.created_at)} for r in regs if r.statut in EN_COURS],
        "plus_declenchees": [{"regle": rid, "description": desc.get(rid), "alertes": n} for rid, n in top],
    }


# ---------------------------------------------------------------- registre des règles (IV.2.1.i)
REGISTRE_COLONNES = ["regle", "description", "niveau", "groupes", "premiere_vue", "derniere_vue", "alertes_total",
                     "reglage", "type", "application", "origine", "statut", "motif", "valide_par", "mis_en_service_le",
                     "par", "version_regles", "retire_le", "retire_par", "motif_retrait"]


def registre(db: DbSession, tenant: Tenant, now: datetime) -> list[dict]:
    """Une ligne par règle connue du client, puis une ligne par période de mise en service de chacun de ses réglages
    (retirés compris, avec leur date de retrait) [PDIS IV.2.1.i]."""
    regles = {r.rule_id: r for r in db.scalars(select(RegleClient).where(RegleClient.tenant_id == tenant.id))}
    regs = db.scalars(select(Reglage).where(Reglage.tenant_id == tenant.id).order_by(Reglage.seq)).all()
    evs = _statuts(db, [r.id for r in regs])
    par_regle: dict[str | None, list] = {}
    for r in regs:
        par_regle.setdefault(r.rule_id, []).append(r)
    vide = dict.fromkeys(REGISTRE_COLONNES, "")
    out = []
    cles = sorted(set(regles) | {k for k in par_regle if k}, key=lambda k: (len(k), k)) + ([None] if None in par_regle else [])
    for rid in cles:
        rc = regles.get(rid)
        tete = {**vide, "regle": rid or "", "description": rc.description if rc else "",
                "niveau": rc.niveau if rc else "", "groupes": " ".join(rc.groupes or []) if rc else "",
                "premiere_vue": rfc3339(rc.premiere_vue_at) if rc else "",
                "derniere_vue": rfc3339(rc.derniere_vue_at) if rc else "", "alertes_total": rc.alertes_total if rc else ""}
        if rid is not None:
            out.append(tete)
        for r in par_regle.get(rid, []):
            ligne = {**vide, "regle": rid or "", "description": tete["description"] or (r.definition or {}).get("description", ""),
                     "reglage": r.ref, "type": r.type, "application": r.application, "origine": r.origine,
                     "statut": r.statut, "motif": r.motif, "valide_par": r.valide_par or ""}
            periodes = _periodes(r, evs.get(r.id, []), now)
            if not periodes:
                out.append(ligne)
            for p in periodes:
                out.append({**ligne, "mis_en_service_le": rfc3339(p["debut"]), "par": p["par"],
                            "version_regles": p["version"] or "", "retire_le": rfc3339(p["fin"]) if p["fin"] else "",
                            "retire_par": p["retire_par"] or ("keryx" if p["expire"] else ""),
                            "motif_retrait": p["fin_motif"] or ""})
    return out


# ---------------------------------------------------------------- indicateurs PDIS IV.5.1.e, f
def indicateurs(db: DbSession, tenants: dict[str, Tenant], mois: list[tuple[str, datetime, datetime]],
                debut: datetime, fin: datetime, now: datetime) -> dict:
    ch = changements(db, tenants, debut, fin, now)
    par_mois = []
    for m, d, f in mois:
        dedans = [x for x in ch if rfc3339(d) <= x["date"] < rfc3339(f)]
        par_mois.append({"mois": m, **comptes(dedans)})
    delais = [x["delai_demande_j"] for x in ch if x["delai_demande_j"] is not None]
    return {"connues": db.scalar(select(func.count()).select_from(RegleClient).where(
                RegleClient.tenant_id.in_(list(tenants)))) or 0 if tenants else 0,
            "par_mois": par_mois,
            "delai_demande_client_j": {"moyenne": _moyenne(delais), "n": len(delais)}}


# ---------------------------------------------------------------- bulletin en PDF
TYPES = {"exception": "Exception ciblée", "niveau": "Changement de niveau", "desactivation": "Désactivation",
         "nouvelle_regle": "Nouvelle règle"}
ORIGINES = {"faux_positifs": "Faux positifs", "demande_client": "Demande du client", "veille": "Veille",
            "seuil": "Seuil de faux positifs", "autre": "Autre"}
EFFETS = {"creee": "Créée", "modifiee": "Modifiée", "retiree": "Retirée", "retablie": "Rétablie"}
EVENEMENTS = {"mise_en_service": "Mise en service", "retrait": "Retrait", "expiration": "Fin de l'exception"}
STATUTS = {"a_examiner": "À examiner", "propose": "Proposé", "valide": "Validé", "deploye": "Déployé",
           "verifie": "Vérifié", "abandonne": "Abandonné"}
APPLICATIONS = {"wazuh_manuel": "Wazuh, à la main", "keryx": "Keryx, à l'ingestion"}


def pdf(b: dict) -> bytes:
    from .pdf import Pdf, fmt_date
    debut = datetime.fromisoformat(b["periode"]["debut"].replace("Z", "+00:00")).strftime("%d/%m/%Y")
    fin = (datetime.fromisoformat(b["periode"]["fin"].replace("Z", "+00:00")) - timedelta(days=1)).strftime("%d/%m/%Y")
    doc = Pdf(f"Bulletin d'état des règles : {b['client']['name']}", f"Période du {debut} au {fin}", "TLP:AMBER",
              fmt_date(b["genere_le"]))
    s = b["resume"]
    doc.h2("Synthèse")
    doc.kv([("Règles de détection connues", s["regles_connues"]), ("Règles déclenchées sur la période", s["regles_vues"]),
            ("Règles créées", s["creees"]), ("Règles modifiées", s["modifiees"]), ("Règles retirées", s["retirees"]),
            ("Règles vues pour la première fois", s["nouvelles_regles"]),
            ("Réglages en service", s["reglages_en_service"]), ("Réglages en cours d'examen", s["reglages_en_cours"]),
            ("Délai moyen après une demande du client",
             "—" if s["delai_demande_client_j"] is None else f"{s['delai_demande_client_j']} j"),
            ("Version du jeu de règles", b.get("version_regles") or "—")])
    if s["par_origine"]:
        doc.table(["Origine", "Créées", "Modifiées", "Retirées"],
                  [[ORIGINES.get(k, k), v["creees"], v["modifiees"], v["retirees"]] for k, v in s["par_origine"].items()],
                  widths=[4, 2, 2, 2])
    doc.h2("Règles créées, modifiées ou retirées")
    doc.table(["Date", "Règle", "Effet", "Réglage", "Type", "Origine", "Motif"],
              [[fmt_date(x["date"]), f"{x['regle'] or '—'} {x['description'] or ''}".strip(), EFFETS[x["effet"]],
                f"{x['reglage']} · {EVENEMENTS[x['evenement']]}", TYPES.get(x["type"], x["type"]),
                ORIGINES.get(x["origine"], x["origine"]), x["motif"]] for x in b["changements"]],
              widths=[2.6, 3.4, 1.9, 2.5, 2.1, 1.9, 4.6], vide="Aucune règle créée, modifiée ou retirée sur la période.")
    doc.h2("Règles vues pour la première fois")
    doc.table(["Règle", "Description", "Niveau", "Première alerte"],
              [[n["regle"], n["description"], n["niveau"], fmt_date(n["premiere_vue_at"])] for n in b["nouvelles_regles"]],
              widths=[2, 7, 1.5, 3], vide="Aucune.")
    doc.h2("Réglages en service")
    doc.table(["Réglage", "Règle", "Type", "Application", "Depuis", "Fin", "Écartées"],
              [[x["reglage"], x["regle"], TYPES.get(x["type"], x["type"]), APPLICATIONS.get(x["application"], x["application"]),
                fmt_date(x["depuis"]), fmt_date(x["fin"]) if x["fin"] else "—", x["alertes_ecartees"]] for x in b["en_service"]],
              widths=[2, 1.8, 2.6, 2.6, 2.6, 2.6, 1.8], vide="Aucun.")
    doc.h2("Réglages en cours d'examen")
    doc.table(["Réglage", "Règle", "Type", "État", "Origine", "Ouvert le"],
              [[x["reglage"], x["regle"], TYPES.get(x["type"], x["type"]), STATUTS.get(x["statut"], x["statut"]),
                ORIGINES.get(x["origine"], x["origine"]), fmt_date(x["cree_le"])] for x in b["en_cours"]],
              widths=[2, 2, 2.5, 2, 2.5, 3], vide="Aucun.")
    doc.h2("Les 20 règles les plus déclenchées")
    doc.table(["Règle", "Description", "Alertes"], [[x["regle"], x["description"], x["alertes"]] for x in b["plus_declenchees"]],
              widths=[2, 9, 2], vide="Aucune alerte sur la période.")
    return doc.render()
