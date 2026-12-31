"""Ingestion d'une alerte Wazuh → ticket pré-rempli (ou rattachement à un ticket ouvert).

[PDIS IV.2.1.w] contenu minimal du ticket ; [IV.2.1.aa] contexte rattaché ;
[IV.2.1.bb] registre chronologique par client ; [IV.2.3.g, h] notification minimale enregistrée.
L'alerte est une donnée non fiable : chaque champ est typé, borné et échappé.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import timedelta

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session as DbSession

from . import alerte_wazuh, analyse_llm, astreinte, audit, observables, rafales, reglages, regles
from .alerte_wazuh import COMPLIANCE_KEYS, USEFUL_DATA_KEYS, AlertRejected, Alerte, _dict, _sans_controle, _str, _str_list  # noqa: F401
from .config import Settings
from .db import verrouiller_ligne
from .ids import as_utc, parse_wazuh_timestamp, utcnow
from .mitre import enrich
from .models import TERMINAL_STATUSES, AlerteEcartee, Notification, RawAlert, Reglage, Tenant, Ticket, TicketEvent, tlp_initial
from .notify import queue_new_ticket
from .sanitize import clean_html, esc
from .severity import criticite_initiale, criticite_wazuh5, importance_equipement


@dataclass
class IngestResult:
    status: str            # created | merged | ignored | battement | duplicate | ecartee
    ticket: Ticket | None
    reason: str | None = None
    notifications: list[Notification] = field(default_factory=list)


TITLE_MAX = 100  # longueur maximale de la partie « description » du titre


def short_title(description: str, agent_name: str) -> str:
    """Titre lisible dans la file : la description de la règle, espaces normalisés, coupée à TITLE_MAX caractères sur
    une limite de mot (une règle peut insérer une ligne de commande entière dans sa description, ex. Sysmon/PowerShell).
    La description complète reste dans le corps du ticket et dans `rule_description`."""
    text = " ".join(description.split())
    if len(text) > TITLE_MAX:
        cut = text[:TITLE_MAX]
        space = cut.rfind(" ")
        text = (cut[:space] if space >= TITLE_MAX * 0.6 else cut).rstrip(" ,;:-") + "…"
    agent = " ".join(agent_name.split())
    return f"{text} - {agent or 'agent inconnu'}"


def build_body(a: Alerte) -> str:
    """Corps du ticket : le même tableau pour une alerte 4.x et pour un finding 5.x (ADR-0047)."""
    rows = [
        ("Rule", f"{a.rule_id} - niveau {a.niveau_origine[:16]}"),
        ("Description", a.description),
        ("Agent", f"{a.agent_id} · {a.agent_name} · {a.agent_ip}"),
        ("Timestamp Wazuh", a.horodatage),
        ("Emplacement", a.emplacement),
        ("Decoder" if a.format == alerte_wazuh.FORMAT_4 else "Intégration", a.decodeur),
        ("Identifiant d'alerte", a.wazuh_id or ""),
        *a.donnees,
    ]
    table = "".join(f'<tr><th scope="row">{esc(k)}</th><td>{esc(v)}</td></tr>' for k, v in rows)
    body = (
        f"<p>Alerte Wazuh reçue : <strong>{esc(a.description.rstrip('.'))}</strong>.</p>"
        f"<table><tbody>{table}</tbody></table>"
    )
    if a.journal:
        body += f"<h3>Raw log</h3><pre><code>{esc(a.journal)}</code></pre>"
    return clean_html(body)


def next_ref(db: DbSession, tenant: Tenant) -> tuple[int, str]:
    """Incrément atomique en base (UPDATE … RETURNING) : pas de doublon sous charge concurrente."""
    seq = db.execute(
        update(Tenant).where(Tenant.id == tenant.id).values(next_seq=Tenant.next_seq + 1).returning(Tenant.next_seq)
    ).scalar_one() - 1
    return seq, f"{tenant.key}-{seq}"


def brute(alerte) -> tuple[str, str]:
    """Texte conservé d'une alerte et son empreinte SHA-256."""
    raw = json.dumps(alerte, ensure_ascii=False, sort_keys=True)
    try:
        octets = raw.encode("utf-8")
    except UnicodeEncodeError:
        # Demi-codet isolé dans l'alerte : l'original est gardé échappé, seule forme enregistrable.
        raw = json.dumps(alerte, ensure_ascii=True, sort_keys=True)
        octets = raw.encode("ascii")
    return raw, hashlib.sha256(octets).hexdigest()


def criticite_de(settings: Settings, a: Alerte) -> str | None:
    """Criticité tirée du niveau Wazuh ; None sous le seuil d'entrée."""
    if a.format == alerte_wazuh.FORMAT_5:
        return criticite_wazuh5(a.niveau_origine, settings.min_niveau_wazuh5)
    return criticite_initiale(a.niveau, settings.min_rule_level)


# ---------------------------------------------------------------- alerte déjà reçue
def _meme_alerte(modele, tenant_id: str, wazuh_id: str, origine: str | None):
    """Condition « cette alerte est déjà là » (ADR-0049). Une alerte 4.x se reconnaît à son identifiant ET au manager
    qui l'a écrite : l'identifiant seul n'est unique que chez un manager, et un client peut en avoir plusieurs. Une
    ligne sans origine (alerte reçue avant la 0.21.0, finding de Wazuh 5) ou une alerte sans nom de manager se
    comparent sur l'identifiant seul, comme avant : dans le doute, l'alerte est tenue pour déjà reçue."""
    conditions = [modele.tenant_id == tenant_id, modele.wazuh_id == wazuh_id]
    if origine:
        conditions.append(or_(modele.origine.is_(None), modele.origine == origine))
    return conditions


def deja_connues(db: DbSession, tenant_id: str, cles: list[tuple[str | None, str | None]]) -> set[tuple]:
    """Parmi ces clés (identifiant, origine), celles d'alertes déjà reçues par ce client, gardées avec un ticket ou
    écartées par un réglage. Lecture seule, pour la relecture de l'indexeur : une alerte déjà là ne repasse pas par
    l'ingestion. L'ingestion refait ce contrôle sous le verrou du client : c'est lui qui fait foi."""
    ids = sorted({i for i, _ in cles if i})
    if not ids:
        return set()
    vues: dict[str, set] = {}
    for modele in (RawAlert, AlerteEcartee):
        for wazuh_id, origine in db.execute(select(modele.wazuh_id, modele.origine)
                                            .where(modele.tenant_id == tenant_id, modele.wazuh_id.in_(ids))):
            vues.setdefault(wazuh_id, set()).add(origine)
    return {(i, o) for i, o in cles if i in vues and (not o or None in vues[i] or o in vues[i])}


# ---------------------------------------------------------------- ingestion
MAX_RAW_PER_TICKET = 500
_CRIT_RANK = {"Faible": 1, "Moyenne": 2, "Élevée": 3, "Critique": 4}


def ingest_alert(db: DbSession, settings: Settings, tenant: Tenant, alert: dict, actor: str,
                 exceptions: bool = True) -> IngestResult:
    """`alert` : alerte Wazuh 4.x ou finding Wazuh 5.x ; son format fait foi (keryx/alerte_wazuh.py, ADR-0047).
    `exceptions` : appliquer les exceptions de Keryx (ADR-0040, lot 6) ; faux pour faire un ticket d'une alerte
    écartée."""
    original = alert
    a = alerte_wazuh.lire(alert)
    alert = a.corps
    if a.battement:
        # Battement de cœur de la chaîne (ADR-0032) : reconnu avant le seuil de niveau, jamais de ticket.
        return IngestResult("battement", None, notifications=astreinte.receive_heartbeat(db, settings, tenant, a.source_battement))
    level = a.niveau
    if a.format == alerte_wazuh.FORMAT_5:
        crit = criticite_wazuh5(a.niveau_origine, settings.min_niveau_wazuh5)
        if crit is None:
            return IngestResult("ignored", None, f"niveau {a.niveau_origine} sous le threshold {settings.min_niveau_wazuh5}")
    else:
        crit = criticite_initiale(level, settings.min_rule_level)
        if crit is None:
            return IngestResult("ignored", None, f"niveau {level} sous le threshold {settings.min_rule_level}")

    rule_id = a.rule_id
    if not rule_id:
        raise AlertRejected("rule.id vide.")
    # Criticité imposée par le manager pour cette règle chez ce client (le niveau Wazuh reste le seuil d'entrée).
    impose = (tenant.criticite_regles or {}).get(rule_id)
    crit_source = "regle_client" if impose in _CRIT_RANK else "niveau_wazuh"
    if impose in _CRIT_RANK:
        crit = impose
    agent_id = a.agent_id
    detected = parse_wazuh_timestamp(a.horodatage)
    now = utcnow()
    raw, raw_hash = brute(original)
    wazuh_id, origine = a.wazuh_id, a.origine

    # Sérialise l'ingestion par client (PostgreSQL : verrou de ligne ; SQLite : sans effet, déjà sérialisé) :
    # deux alertes simultanées de même règle et même agent ne créent plus deux tickets. FOR NO KEY UPDATE : les
    # ingestions s'excluent entre elles sans bloquer l'ajout de lignes rattachées au client par une autre requête.
    db.execute(select(Tenant.id).where(Tenant.id == tenant.id).with_for_update(key_share=True))

    # Idempotence : une alerte déjà reçue (même identifiant Wazuh, même manager d'origine) n'est pas comptée deux
    # fois : le script Wazuh réessaie après un délai dépassé, et le rattrapage relit l'indexeur (ADR-0049).
    if wazuh_id:
        dup = db.scalars(select(RawAlert).where(*_meme_alerte(RawAlert, tenant.id, wazuh_id, origine)).limit(1)).first()
        if dup:
            return IngestResult("duplicate", db.get(Ticket, dup.ticket_id))
        if exceptions:
            ecartee = db.scalars(select(AlerteEcartee).where(*_meme_alerte(AlerteEcartee, tenant.id, wazuh_id, origine))
                                 .limit(1)).first()
            if ecartee:
                return IngestResult("ecartee", None, db.get(Reglage, ecartee.reglage_id).ref)

    # Catalogue des règles du client (PDIS IV.2.1.i, ADR-0040), sous le verrou du client pris plus haut.
    regles.observer(db, tenant.id, rule_id, a.description, level, a.groupes, now, niveau_texte=a.niveau_origine,
                    espace=a.espace)
    if tenant.wazuh_format_vu != a.format:
        tenant.wazuh_format_vu = a.format      # version de Wazuh du client quand l'API du manager n'est pas reliée

    # Exception appliquée par Keryx (ADR-0040, lot 6) : alerte écartée mais gardée, jamais une Élevée ou une Critique.
    if exceptions:
        r = reglages.ecarter(db, tenant.id, a.corps, rule_id=rule_id, criticite=crit,
                             agent_name=a.agent_name or None, raw=raw, sha256=raw_hash,
                             wazuh_id=wazuh_id, origine=origine, now=now, actor=actor, format=a.format)
        if r is not None:
            return IngestResult("ecartee", None, r.ref)

    # Dédoublonnage : même client, même règle, même agent, ticket encore ouvert, vu récemment.
    window_start = now - timedelta(minutes=settings.dedup_minutes)
    candidates = db.scalars(
        select(Ticket).where(
            Ticket.tenant_id == tenant.id,
            Ticket.rule_id == rule_id,
            Ticket.agent_id == agent_id,
            Ticket.status.not_in(TERMINAL_STATUSES),
        ).order_by(Ticket.last_seen_at.desc())
    ).all()
    existing = next((t for t in candidates if as_utc(t.last_seen_at) >= window_start), None)
    if existing is not None:
        # Verrou de ligne du ticket avant le journal d'audit (même ordre que l'API), puis relecture : un ticket clos
        # entre-temps par l'équipe ne reçoit plus l'alerte, un nouveau ticket est ouvert.
        existing = verrouiller_ligne(db, Ticket, existing.id)
        if existing is not None and existing.status in TERMINAL_STATUSES:
            existing = None

    if existing:
        notifications: list[Notification] = []
        existing.occurrences += 1
        existing.last_seen_at = now
        existing.updated_at = now
        if _CRIT_RANK[crit] > _CRIT_RANK.get(existing.criticite_initiale, 0):
            existing.criticite_initiale = crit  # la criticité ne redescend jamais lors d'une fusion
            existing.rule_level, existing.rule_niveau = level, a.niveau_origine
            # Devenu protégé (Élevée, Critique) sans avoir jamais prévenu l'astreinte (retenu pendant une rafale, ou ouvert
            # sous les criticités choisies) : elle est prévenue maintenant, sauf si l'équipe s'en occupe déjà.
            if existing.astreinte_at is None and existing.acquitted_at is None and rafales.protege(existing):
                notifications = astreinte.queue_new_ticket(db, settings, tenant, existing, actor)
        kept = db.scalar(select(func.count()).select_from(RawAlert).where(RawAlert.ticket_id == existing.id))
        # Plafond de stockage : au-delà, seule l'empreinte de l'alerte est conservée.
        payload = raw if kept < MAX_RAW_PER_TICKET else json.dumps({"non_conserve": "plafond atteint", "sha256": raw_hash})
        db.add(RawAlert(ticket_id=existing.id, tenant_id=tenant.id, wazuh_id=wazuh_id, origine=origine, sha256=raw_hash,
                        payload=payload))
        observables.enregistrer(db, existing.id, tenant.id, alert)   # même au-delà du plafond d'alertes conservées
        db.add(TicketEvent(ticket_id=existing.id, actor=actor, action="occurrence",
                           details={"occurrences": existing.occurrences, "wazuh_id": wazuh_id}))
        audit.record(db, actor, "ticket.merge_alert", "ticket", existing.ref, tenant.id,
                     {"occurrences": existing.occurrences, "alert_sha256": raw_hash})
        return IngestResult("merged", existing, notifications=notifications)

    mitre, mitre_source = enrich(db, a.regle_mitre())
    seq, ref = next_ref(db, tenant)
    description = a.description
    title = short_title(description, a.agent_name)
    agent_ip = a.agent_ip or None
    importance, importance_source = importance_equipement(tenant, a.agent_name, a.importance_label)
    ticket = Ticket(
        tenant_id=tenant.id, seq=seq, ref=ref, title=title, tlp=tlp_initial(tenant.tlp_plancher),
        body_html=build_body(a), status="nouveau",
        criticite_initiale=crit, importance=importance,
        rule_id=rule_id, rule_level=level, rule_niveau=a.niveau_origine, format_alerte=a.format,
        rule_description=description, rule_groups=a.groupes,
        agent_id=agent_id, agent_name=a.agent_name, agent_ip=agent_ip,
        mitre=mitre, mitre_source=mitre_source, classification=a.classification,
        niveau_classification=tenant.niveau_classification_defaut or "Non protégé",
        rule_version=a.version_regle or tenant.version_regles,
        collecteur=a.collecteur,
        occurrences=1, detected_at=detected, last_seen_at=now, created_at=now, updated_at=now,
    )
    db.add(ticket)
    db.flush()
    db.add(RawAlert(ticket_id=ticket.id, tenant_id=tenant.id, wazuh_id=wazuh_id, origine=origine, sha256=raw_hash, payload=raw))
    observables.enregistrer(db, ticket.id, tenant.id, alert)
    db.add(TicketEvent(ticket_id=ticket.id, actor=actor, action="creation", visible_client=True,
                       details={"rule_id": rule_id, "rule_level": level, "criticite_initiale": crit, "criticite_source": crit_source,
                                "mitre_source": mitre_source, "niveau_origine": a.niveau_origine,
                                "importance_source": importance_source}))
    notifications = queue_new_ticket(db, settings, tenant, ticket)
    # Équipe (ADR-0032). Rafale d'une même règle : un seul message, puis l'astreinte n'est appelée que pour un ticket
    # protégé (keryx/rafales.py).
    annonce, n_regle = rafales.surveiller(db, ticket, now)
    if annonce:
        notifications += rafales.annoncer(db, settings, tenant, ticket, n_regle)
    retenue = n_regle > rafales.SEUIL and not rafales.protege(ticket)
    if not retenue:
        notifications += astreinte.queue_new_ticket(db, settings, tenant, ticket, actor)
    audit.record(db, actor, "ticket.create", "ticket", ref, tenant.id,
                 {"rule_id": rule_id, "level": level, "alert_sha256": raw_hash,
                  **({"astreinte": "retenue_rafale"} if retenue and tenant.astreinte_active else {})})
    # Analyse assistée par le modèle local, mise en file (ADR-0039). File du client pleine : le ticket reste sans analyse,
    # l'analyste peut la demander.
    if settings.llm_actif and (rafales.protege(ticket) or analyse_llm.place_libre(db, settings, tenant.id)):
        analyse_llm.mettre_en_file(db, ticket, "systeme")
    return IngestResult("created", ticket, notifications=notifications)
