"""Catalogue des règles de détection par client et indicateurs par règle (ADR-0040).

[PDIS IV.2.1.i : liste des règles de détection par commanditaire, avec leur historique ; IV.5.1.e : classement des
règles les plus déclenchées ; IV.3.8.g : cloisonnement par client] Le catalogue est tenu par l'ingestion. Les
indicateurs sont calculés à la demande à partir des tickets : rien n'est recopié, un verdict corrigé ou effacé (ticket
rouvert) change aussitôt le taux de faux positifs.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from .ids import as_utc, rfc3339
from .models import RawAlert, RegleClient, Tenant, Ticket

FENETRE_DEFAUT_J = 30      # fenêtre des indicateurs, réglable par requête (1 à 366 jours)
AVERES_J = 180             # recul pour signaler qu'une règle a déjà détecté un incident avéré
VRAIS_POSITIFS = ("vrai_positif_avere", "vrai_positif_non_avere")
TRIS = ("fp", "alertes", "tickets", "derniere", "regle")


def observer(db: DbSession, tenant_id: str, rule_id: str, description: str, niveau: int, groupes: list,
             now: datetime, niveau_texte: str | None = None, espace: str | None = None) -> RegleClient:
    """Inscrit ou met à jour la règle dans le catalogue du client. Appelé sous le verrou d'ingestion du client : deux
    alertes simultanées du même client ne créent pas deux lignes."""
    r = db.scalars(select(RegleClient).where(RegleClient.tenant_id == tenant_id, RegleClient.rule_id == rule_id)).first()
    if r is None:
        r = RegleClient(tenant_id=tenant_id, rule_id=rule_id, description=description, niveau=niveau,
                        niveau_texte=niveau_texte, espace=espace,
                        groupes=list(groupes), premiere_vue_at=now, derniere_vue_at=now, alertes_total=1)
        db.add(r)
        return r
    r.description, r.niveau, r.derniere_vue_at = description, niveau, now
    if niveau_texte is not None:
        r.niveau_texte = niveau_texte
    if espace is not None and r.espace != espace:
        r.espace, r.cm_id = espace, None       # règle passée d'un espace à l'autre : correspondance à relire
    if list(r.groupes or []) != list(groupes):
        r.groupes = list(groupes)
    r.alertes_total = (r.alertes_total or 0) + 1
    return r


def _pct(n: int, d: int) -> float | None:
    return round(100 * n / d, 1) if d else None


def _moyenne_h(valeurs: list[float]) -> float | None:
    return round(sum(valeurs) / len(valeurs), 1) if valeurs else None


def indicateurs(db: DbSession, tenants: dict[str, Tenant], start: datetime, end: datetime,
                rule_id: str | None = None) -> dict[tuple[str, str], dict]:
    """Indicateurs par (client, règle) sur les tickets créés dans [start, end[ :
    - qualifies : tickets portant un verdict ; faux_positifs : verdict « faux_positif » ;
    - taux_fp = faux_positifs / qualifies (vide sans ticket qualifié) ; taux_fp_pondere : même rapport compté en
      alertes (occurrences des tickets) ;
    - non_qualifies, vrais_positifs, délai moyen de qualification (heures, création -> qualification) ;
    - alertes_fenetre : alertes brutes reçues dans la fenêtre (une alerte purgée par la rétention n'est plus comptée) ;
    - averes_180j : incidents avérés sur 180 jours, pour ne pas régler à l'aveugle une règle qui a déjà servi."""
    ids = list(tenants)
    if not ids:
        return {}
    filtre = [Ticket.tenant_id.in_(ids), Ticket.created_at >= start, Ticket.created_at < end]
    if rule_id is not None:
        filtre.append(Ticket.rule_id == rule_id)
    out: dict[tuple[str, str], dict] = {}

    def ligne(k):
        return out.setdefault(k, {"tickets": 0, "qualifies": 0, "faux_positifs": 0, "vrais_positifs": 0, "occ_q": 0,
                                  "occ_fp": 0, "_qualif": [], "alertes_fenetre": 0, "averes_180j": 0})

    for tid, rid, verdict, occ, cree, qualifie in db.execute(select(
            Ticket.tenant_id, Ticket.rule_id, Ticket.verdict, Ticket.occurrences, Ticket.created_at,
            Ticket.qualified_at).where(*filtre)):
        x = ligne((tid, rid))
        x["tickets"] += 1
        if verdict:
            x["qualifies"] += 1
            x["occ_q"] += occ or 1
            if verdict == "faux_positif":
                x["faux_positifs"] += 1
                x["occ_fp"] += occ or 1
            elif verdict in VRAIS_POSITIFS:
                x["vrais_positifs"] += 1
            if qualifie is not None:
                x["_qualif"].append((as_utc(qualifie) - as_utc(cree)).total_seconds() / 3600)
    alertes = select(Ticket.tenant_id, Ticket.rule_id, func.count(RawAlert.id)).join(
        RawAlert, RawAlert.ticket_id == Ticket.id).where(
        Ticket.tenant_id.in_(ids), RawAlert.received_at >= start, RawAlert.received_at < end)
    if rule_id is not None:
        alertes = alertes.where(Ticket.rule_id == rule_id)
    for tid, rid, n in db.execute(alertes.group_by(Ticket.tenant_id, Ticket.rule_id)):
        ligne((tid, rid))["alertes_fenetre"] = n
    averes = select(Ticket.tenant_id, Ticket.rule_id, func.count(Ticket.id)).where(
        Ticket.tenant_id.in_(ids), Ticket.verdict == "vrai_positif_avere", Ticket.created_at >= end - timedelta(days=AVERES_J))
    if rule_id is not None:
        averes = averes.where(Ticket.rule_id == rule_id)
    for tid, rid, n in db.execute(averes.group_by(Ticket.tenant_id, Ticket.rule_id)):
        ligne((tid, rid))["averes_180j"] = n
    for x in out.values():
        x["non_qualifies"] = x["tickets"] - x["qualifies"]
        x["taux_fp"] = _pct(x["faux_positifs"], x["qualifies"])
        x["taux_fp_pondere"] = _pct(x.pop("occ_fp"), x.pop("occ_q"))
        x["qualification_moyenne_h"] = _moyenne_h(x.pop("_qualif"))
    return out


def _vide() -> dict:
    return {"tickets": 0, "qualifies": 0, "faux_positifs": 0, "vrais_positifs": 0, "non_qualifies": 0,
            "taux_fp": None, "taux_fp_pondere": None, "qualification_moyenne_h": None, "alertes_fenetre": 0,
            "averes_180j": 0}


def vue(t: Tenant, rule_id: str, r: RegleClient | None, ind: dict | None) -> dict:
    return {"client": t.key, "rule_id": rule_id,
            "description": r.description if r else None, "niveau": r.niveau if r else None,
            "niveau_texte": (r.niveau_texte or str(r.niveau)) if r else None,
            "espace": r.espace if r else None, "cm_id": r.cm_id if r else None,
            "groupes": list(r.groupes or []) if r else [],
            "premiere_vue_at": rfc3339(r.premiere_vue_at) if r else None,
            "derniere_vue_at": rfc3339(r.derniere_vue_at) if r else None,
            "alertes_total": r.alertes_total if r else 0,
            "criticite_imposee": (t.criticite_regles or {}).get(rule_id),
            **(ind or _vide())}


def catalogue(db: DbSession, tenants: dict[str, Tenant], start: datetime, end: datetime) -> list[dict]:
    """Toutes les règles connues des clients donnés, avec leurs indicateurs sur la fenêtre."""
    ind = indicateurs(db, tenants, start, end)
    connues = {(r.tenant_id, r.rule_id): r for r in db.scalars(
        select(RegleClient).where(RegleClient.tenant_id.in_(list(tenants))))} if tenants else {}
    return [vue(tenants[tid], rid, connues.get((tid, rid)), ind.get((tid, rid)))
            for tid, rid in sorted(set(connues) | set(ind))]


def trier(items: list[dict], tri: str) -> list[dict]:
    if tri == "alertes":
        return sorted(items, key=lambda x: (-x["alertes_fenetre"], -x["alertes_total"], x["client"], x["rule_id"]))
    if tri == "tickets":
        return sorted(items, key=lambda x: (-x["tickets"], x["client"], x["rule_id"]))
    if tri == "derniere":
        return sorted(items, key=lambda x: (x["derniere_vue_at"] or ""), reverse=True)
    if tri == "regle":
        return sorted(items, key=lambda x: (x["client"], x["rule_id"]))
    # fp : les règles les plus bruyantes d'abord, à taux égal celles qui reposent sur le plus de tickets qualifiés ;
    # une règle sans ticket qualifié passe après.
    return sorted(items, key=lambda x: (x["taux_fp"] is None, -(x["taux_fp"] or 0), -x["qualifies"], x["client"], x["rule_id"]))
