"""Points de contrôle et vérification automatiques du journal d'audit.

Principe (ADR-0007, complément du 23/12/2026 sur les points de contrôle automatiques ; constats C9, C10 et C12 du
rapport sur le journal ; ADR-0041) : une tâche périodique, `tache_controle_journal`, fait à chaque passage :

1. Vérification. La chaîne et les sceaux sont recalculés depuis le dernier point de contrôle vérifié (vérification
   incrémentale, rapide sur un gros journal), ou depuis le début au premier passage, après une rupture et au plus
   tard tous les `KERYX_AUDIT_VERIF_COMPLETE_S`. Puis chaque point de contrôle conservé (table `audit_controles`,
   dernière ligne du fichier externe s'il est réglé) est comparé au journal : l'entrée de ce numéro doit exister et
   porter ce sceau, ce qui détecte la suppression des dernières entrées.
2. Rupture : entrée d'audit `audit.controle_rompu` (une par rupture constatée, pas une par passage), message
   d'erreur au journal applicatif, état « rompu » avec le numéro de la première entrée en défaut, lu par « État du
   système » et le bandeau de l'administration. Aucun point de contrôle n'est posé sur une chaîne rompue.
3. Point de contrôle, si la chaîne est intègre et que le journal a avancé : une entrée `audit.point_controle` est
   écrite sous le verrou du journal, après vérification de ce qui a été écrit entre-temps. Le point est le numéro
   et le sceau de cette entrée (`seq:sceau`, valeur admise par `keryx verify-audit --checkpoint`) ; son champ objet
   porte le sceau de l'entrée précédente (tête du journal), sa date est celle de l'entrée, en UTC.
4. Sortie de Keryx. L'entrée part par l'exportateur à curseur comme toute entrée du journal : sa ligne syslog porte
   numéro, sceau et sceau de tête même quand les détails sont masqués. En option : ligne ajoutée à un fichier d'un
   répertoire monté (`KERYX_AUDIT_CONTROLE_DIR`) et jeton d'horodatage RFC 3161 si l'autorité est réglée (un par
   24 h au plus), conservé en base et déposé dans le même répertoire.

Limite inchangée : qui détient la base et la clé maîtresse peut réécrire la chaîne et les points conservés en base ;
seules les copies sorties de Keryx (récepteur syslog, fichier d'un autre volume, jeton d'horodatage) s'y opposent.
Les journaux rapatriés des portails sont vérifiés à leur arrivée par la synchronisation (ADR-0037) ; leur rupture
(`portails.audit_rompu_seq`) est reprise dans le même état.
[PDIS IV.3.9.c ; ISO/IEC 27002:2022 8.15 (texte non consulté) ; RFC 3161 ; OWASP ASVS 5.0 16.3.4, 16.4.2]
"""
from __future__ import annotations

import hmac
import json
import logging
import os
from datetime import datetime, timedelta

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session as DbSession

from . import audit, barriere, modes
from . import portee as portee_orm
from .config import Settings
from .db import make_session_factory, serialize_writes
from .ids import as_utc, rfc3339, utcnow
from .models import AuditControle, AuditEntry, Portail, SystemSetting, Tenant, Timestamp

log = logging.getLogger("keryx.audit")

CLE_ETAT = "audit.controle"                 # ligne de system_settings qui porte l'état du dernier passage
ACTION_POINT = "audit.point_controle"
ACTION_ROMPU = "audit.controle_rompu"
ACTION_RETABLI = "audit.controle_retabli"
ACTION_REPRISE = "audit.controle_reprise"
INTEGRE, ROMPU = "intègre", "rompu"
FICHIER = "keryx-points-de-controle.jsonl"
HORODATAGE_MIN_S = 86400                    # au plus un jeton RFC 3161 par 24 h, quel que soit l'intervalle
MOTIF_POINT_BASE = "point de contrôle conservé en base absent du journal ou différent"
MARGE_HORLOGE_S = 300                       # écart d'horloge toléré avant de tenir une date de l'état pour fausse
MOTIF_POINT_FICHIER = "point de contrôle du fichier externe absent du journal ou différent"


class RepriseRefusee(ValueError):
    """Reprise demandée alors qu'aucune rupture n'est constatée."""


# ---------------------------------------------------------------------------------------------- état conservé
def _lire(db: DbSession) -> dict:
    ligne = db.get(SystemSetting, CLE_ETAT)
    return dict(ligne.value) if ligne is not None else {}


def _ecrire(db: DbSession, etat: dict, acteur: str = "keryx") -> None:
    ligne = db.get(SystemSetting, CLE_ETAT)
    if ligne is None:
        db.add(SystemSetting(key=CLE_ETAT, value=dict(etat), updated_by=acteur[:64]))
    else:
        ligne.value, ligne.updated_at, ligne.updated_by = dict(etat), utcnow(), acteur[:64]


def _date(texte) -> datetime | None:
    try:
        return as_utc(datetime.fromisoformat(texte))
    except (TypeError, ValueError):
        return None


def _socle_frais(db: DbSession):
    """Socle de l'état, relu en base (colonne seule : jamais la valeur gardée par la session)."""
    valeur = db.scalar(select(SystemSetting.value).where(SystemSetting.key == CLE_ETAT))
    return (valeur or {}).get("socle")


def _socle_scelle(db: DbSession, etat: dict) -> tuple[int, str, datetime | None] | None:
    """Socle de la vérification, s'il s'appuie sur le journal : numéro, sceau et date de l'entrée scellée
    `audit.controle_reprise` qu'il désigne. L'état vit dans une table que le rôle applicatif peut écrire : un socle
    qui ne correspond pas à une telle entrée, de même numéro et de même sceau, est ignoré (la vérification repart
    alors du début du journal). La date retenue est celle de l'entrée, pas celle de l'état."""
    socle = etat.get("socle")
    if not isinstance(socle, dict):
        return None
    seq, sceau = socle.get("seq"), socle.get("sceau")
    e = None
    if isinstance(seq, int) and seq > 0 and isinstance(sceau, str):
        e = db.execute(select(AuditEntry.seq, AuditEntry.ts, AuditEntry.actor, AuditEntry.action,
                              AuditEntry.object_type, AuditEntry.object_id, AuditEntry.tenant_id, AuditEntry.details,
                              AuditEntry.prev_hash, AuditEntry.hash).where(AuditEntry.seq == seq)).first()
    if e is not None and e.action == ACTION_REPRISE and hmac.compare_digest(e.hash, sceau) and hmac.compare_digest(
            e.hash, audit._seal(e.prev_hash, audit._payload(e.seq, e.ts, e.actor, e.action, e.object_type,
                                                            e.object_id, e.tenant_id, e.details))):
        return seq, sceau, _date(e.ts)
    log.error("Audit log : le socle de vérification enregistré (entrée %s) ne correspond à aucune entrée "
              "scellée %s. Il est ignoré : la vérification repart du début du journal.",
              audit._neutralize(str(seq))[:20], ACTION_REPRISE)
    return None


# ---------------------------------------------------------------------------------------------- comparaisons
def _point_en_defaut(db: DbSession, socle_seq: int) -> tuple[int, str] | None:
    """Premier point de contrôle conservé en base dont l'entrée n'est plus dans le journal ou n'y porte plus le
    même sceau (suppression des dernières entrées, entrée remplacée)."""
    seq = db.scalar(select(AuditControle.seq).outerjoin(AuditEntry, AuditEntry.seq == AuditControle.seq)
                    .where(AuditControle.seq >= socle_seq,
                           or_(AuditEntry.hash.is_(None), AuditEntry.hash != AuditControle.sceau))
                    .order_by(AuditControle.seq).limit(1))
    db.rollback()
    return (seq, MOTIF_POINT_BASE) if seq is not None else None


def chemin_fichier(settings: Settings) -> str | None:
    return os.path.join(settings.audit_controle_dir, FICHIER) if settings.audit_controle_dir else None


def _dernier_point_du_fichier(chemin: str) -> dict | None:
    """Dernière ligne du fichier externe, ou None s'il n'existe pas encore. Lève OSError ou ValueError s'il est
    illisible."""
    try:
        with open(chemin, "rb") as f:
            f.seek(0, os.SEEK_END)
            taille = f.tell()
            f.seek(max(0, taille - 4096))
            lignes = [x for x in f.read().splitlines() if x.strip()]
    except FileNotFoundError:
        return None
    if not lignes:
        return None
    point = json.loads(lignes[-1].decode("utf-8"))
    if not isinstance(point, dict) or not isinstance(point.get("seq"), int) or not isinstance(point.get("sceau"), str):
        raise ValueError("dernière ligne sans numéro ni sceau")
    return point


def _fichier_en_defaut(db: DbSession, settings: Settings, socle_at: datetime | None) -> tuple[tuple[int, str] | None, str | None]:
    """Compare le dernier point du fichier externe au journal. Renvoie (défaut, erreur de lecture)."""
    try:
        point = _dernier_point_du_fichier(chemin_fichier(settings))
    except (OSError, ValueError) as exc:
        return None, audit._neutralize(f"lecture : {type(exc).__name__} : {exc}")[:300]
    if point is None:
        return None, None
    date = _date(point.get("date"))
    if socle_at is not None and (date is None or date < socle_at):
        return None, None       # point antérieur à une reprise décidée par l'exploitant
    sceau = db.scalar(select(AuditEntry.hash).where(AuditEntry.seq == point["seq"]))
    db.rollback()
    return ((point["seq"], MOTIF_POINT_FICHIER) if sceau != point["sceau"] else None), None


# ---------------------------------------------------------------------------------------------- sorties
def _horodater(db: DbSession, settings: Settings, seq: int, sceau: str, maintenant: datetime) -> str | None:
    """Jeton RFC 3161 du point de contrôle (seule son empreinte sort), un par 24 h au plus. L'appel se fait hors
    transaction. Renvoie l'erreur éventuelle : un échec ne retire rien au point, qui reste conservé et exporté."""
    from . import timestamping as ts
    dernier = db.scalar(select(func.max(AuditControle.created_at)).where(AuditControle.timestamp_id.is_not(None)))
    db.rollback()
    if dernier is not None and (maintenant - as_utc(dernier)).total_seconds() < HORODATAGE_MIN_S:
        return None
    message = ts.message_for("audit", str(seq), sceau)
    barriere.attendre(make_session_factory(db.get_bind()), settings, "timestamp")
    try:
        with ts.make_client(settings) as http:
            r = ts.stamp(settings.tsa_url, message, settings.tsa_ca_file, http=http, policy_oid=settings.tsa_policy_oid)
    except (ts.TimestampError, OSError) as exc:
        log.warning("Point de contrôle %d de l'audit log : timestamp RFC 3161 en échec (%s).", seq, exc)
        return audit._neutralize(str(exc))[:300]
    jeton = Timestamp(object_type="audit", object_id=str(seq), tenant_id=None, message=message.decode(),
                      token=r["token"], gen_time=r["gen_time"], serial=r["serial"], tsa_url=settings.tsa_url,
                      created_by="keryx")
    db.add(jeton)
    db.flush()
    point = db.get(AuditControle, seq)
    if point is not None:
        point.timestamp_id = jeton.id
    db.commit()
    return None


def _ecrire_fichier(db: DbSession, settings: Settings, maintenant: datetime) -> str | None:
    """Ajoute au fichier externe les points qui n'y sont pas encore (rattrapage après un volume indisponible), une
    ligne JSON par point, et dépose à côté le jeton d'horodatage de ceux qui en ont un. Le répertoire n'est jamais
    créé : il doit être un volume monté, hors de la base. Renvoie l'erreur éventuelle."""
    dossier = settings.audit_controle_dir
    try:
        attente = db.execute(select(AuditControle, Timestamp)
                             .outerjoin(Timestamp, Timestamp.id == AuditControle.timestamp_id)
                             .where(AuditControle.fichier_at.is_(None)).order_by(AuditControle.seq).limit(1000)).all()
        if not attente:
            return None
        if not os.path.isdir(dossier):
            raise FileNotFoundError(f"répertoire introuvable : {dossier}")
        lignes = []
        for point, jeton in attente:
            horodatage = None
            if jeton is not None:
                nom = f"keryx-point-de-controle-{point.seq}.tsr"
                with open(os.path.join(dossier, nom), "wb") as f:
                    f.write(jeton.token)
                horodatage = {"serie": jeton.serial, "heure": rfc3339(jeton.gen_time), "fichier": nom}
            lignes.append(json.dumps(
                {"seq": point.seq, "sceau": point.sceau, "valeur": f"{point.seq}:{point.sceau}", "tete_seq": point.seq - 1,
                 "tete": point.tete, "date": rfc3339(point.created_at), "origine": point.origine,
                 "hote": settings.hostname, "horodatage": horodatage}, ensure_ascii=False, sort_keys=True))
        descripteur = os.open(chemin_fichier(settings), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(descripteur, ("\n".join(lignes) + "\n").encode("utf-8"))
            os.fsync(descripteur)
        finally:
            os.close(descripteur)
        for point, _jeton in attente:
            point.fichier_at = maintenant
        db.commit()
        return None
    except OSError as exc:
        db.rollback()
        log.warning("Points de contrôle de l'audit log : écriture dans %s en échec (%s). Ils y seront ajoutés au "
                    "prochain passage.", dossier, exc)
        return audit._neutralize(f"{type(exc).__name__} : {exc}")[:300]


# ---------------------------------------------------------------------------------------------- passage
def passe(SessionLocal, settings: Settings, maintenant: datetime | None = None) -> dict:
    """Un passage complet, sans condition d'échéance : vérification, puis point de contrôle si la chaîne est intègre
    et que le journal a avancé, puis sorties. Renvoie l'état enregistré."""
    now = maintenant or utcnow()
    db = portee_orm.session_systeme(SessionLocal, "contrôle automatique de l'audit log")
    try:
        etat = _lire(db)
        socle_lu = etat.get("socle")
        socle_seq, socle_sceau, socle_at = _socle_scelle(db, etat) or (0, None, None)
        verifie = db.execute(select(AuditControle.seq, AuditControle.sceau).where(AuditControle.verifie_at.is_not(None))
                             .order_by(AuditControle.seq.desc()).limit(1)).first()
        complete_at = _date(etat.get("complete_at"))
        if complete_at is not None and complete_at > now + timedelta(seconds=MARGE_HORLOGE_S):
            complete_at = None      # date à venir (écrite en base, horloge reculée) : elle ne reporte pas l'échéance
        delai = settings.audit_verif_complete_s
        # Complète : premier passage, rupture en cours (elle a pu être constatée avant le dernier point vérifié), ou
        # échéance de la vérification complète.
        complete = (verifie is None or etat.get("etat") == ROMPU or complete_at is None
                    or (delai > 0 and (now - complete_at).total_seconds() >= delai))
        portee = "complète" if complete else "incrémentale"
        if complete:
            depuis = (socle_seq, socle_sceau) if socle_seq else None
        else:
            depuis = (verifie.seq, verifie.sceau)
        db.rollback()

        # 1. Vérification, base relâchée entre les lots.
        res = audit.verifier(db, depuis=depuis, relacher=True)
        defaut = None if res.ok else (res.seq_defaut, res.motif)
        erreur_fichier = None
        if defaut is None:
            defaut = _point_en_defaut(db, socle_seq)
        if defaut is None and settings.audit_controle_dir:
            defaut, erreur_fichier = _fichier_en_defaut(db, settings, socle_at)

        point = None
        entrees = res.entrees
        if defaut is None:
            # 2. Sous le verrou du journal : ce qui a été écrit depuis la fin de la vérification est vérifié à son
            # tour, puis le point est posé. Rien ne peut s'intercaler entre la dernière entrée vérifiée et le point.
            serialize_writes(db, audit.AUDIT_LOCK_ID)
            if _socle_frais(db) != socle_lu:
                return _repris(db)
            reste = audit.verifier(db, depuis=(res.tete_seq, res.tete_sceau) if res.tete_seq else None)
            if not reste.ok:
                defaut = (reste.seq_defaut, reste.motif)
                db.rollback()
            else:
                entrees += max(0, reste.entrees - (1 if res.tete_seq else 0))
                retabli = etat.get("etat") == ROMPU
                if retabli:
                    audit.record(db, "keryx", ACTION_RETABLI, "audit", str(etat.get("seq_defaut")), None,
                                 {"seq": etat.get("seq_defaut"), "motif": etat.get("motif"), "portee": portee})
                    log.warning("Audit log : la vérification automatique ne constate plus la rupture signalée à "
                                "l'entrée %s.", etat.get("seq_defaut"))
                tete_seq, tete_sceau = audit.head(db)
                dernier = db.scalar(select(func.max(AuditControle.seq)))
                if tete_seq > 0 and (dernier is None or tete_seq > dernier):
                    e = audit.record(db, "keryx", ACTION_POINT, "audit", tete_sceau, None,
                                     {"tete_seq": tete_seq, "tete": tete_sceau, "precedent": dernier, "portee": portee,
                                      "entrees_verifiees": entrees})
                    point = (e.seq, e.hash)
                    db.add(AuditControle(seq=e.seq, sceau=e.hash, tete=e.prev_hash, created_at=now, origine="auto",
                                         verifie_at=now))
                    tete_seq = e.seq
                etat.update(etat=INTEGRE, seq_defaut=None, motif=None, rompu_depuis=None, portee=portee,
                            passe_at=rfc3339(now), verifie_at=rfc3339(now), verifie_jusqua=tete_seq, entrees=entrees)
                if complete:
                    etat["complete_at"] = rfc3339(now)
                _ecrire(db, etat)
                db.commit()

        if defaut is not None:
            # 3. Rupture : une entrée d'audit par rupture constatée, et non une par passage.
            seq_defaut, motif = defaut
            serialize_writes(db, audit.AUDIT_LOCK_ID)
            if _socle_frais(db) != socle_lu:
                return _repris(db)
            deja = etat.get("etat") == ROMPU
            if deja and etat.get("seq_defaut") == seq_defaut:
                motif = etat.get("motif") or motif      # même rupture, revue par une vérification d'une autre portée
            else:
                audit.record(db, "keryx", ACTION_ROMPU, "audit", str(seq_defaut), None,
                             {"seq": seq_defaut, "motif": motif, "portee": portee})
                log.error("JOURNAL D'AUDIT ROMPU à l'entrée %s (%s) : vérification automatique %s. Aucun point de "
                          "contrôle n'est posé tant que la rupture n'est pas traitée (docs/exploitation.md).",
                          seq_defaut, motif, portee)
            etat.update(etat=ROMPU, seq_defaut=seq_defaut, motif=motif, portee=portee, passe_at=rfc3339(now),
                        verifie_at=rfc3339(now), rompu_depuis=etat.get("rompu_depuis") if deja else rfc3339(now))
            _ecrire(db, etat)
            db.commit()
            return etat

        # 4. Sorties hors de la base : jeton d'horodatage, puis fichier externe. Un échec est noté, pas fatal.
        erreurs = {"erreur_horodatage": None, "erreur_fichier": erreur_fichier}
        if point is not None and settings.tsa_url:
            erreurs["erreur_horodatage"] = _horodater(db, settings, point[0], point[1], now)
        if settings.audit_controle_dir:
            erreurs["erreur_fichier"] = _ecrire_fichier(db, settings, now) or erreur_fichier
        if any(k not in etat or etat[k] != v for k, v in erreurs.items()):
            etat.update(erreurs)
            _ecrire(db, etat)
            db.commit()
        return etat
    finally:
        db.close()


def _repris(db: DbSession) -> dict:
    """Une reprise (`keryx controle-journal --reprendre`) a été inscrite pendant ce passage : ses conclusions,
    tirées de l'ancien socle, ne sont pas enregistrées. Rend l'état laissé par la reprise ; le passage suivant
    vérifie depuis le nouveau socle."""
    log.info("Audit log : reprise inscrite pendant le passage du contrôle automatique, passage abandonné.")
    etat = dict(db.scalar(select(SystemSetting.value).where(SystemSetting.key == CLE_ETAT)) or {})
    db.rollback()
    return etat


def tache_controle_journal(SessionLocal, settings: Settings) -> dict | None:
    """Tâche périodique : fait un passage s'il est dû, c'est-à-dire si le dernier date de plus de
    `KERYX_AUDIT_CONTROLE_S` (à un dixième près, 60 s au plus, pour un appelant qui se réveille exactement à
    l'intervalle). À appeler aussi souvent qu'on veut : l'échéance est lue dans la base, elle vaut donc après un
    redémarrage et entre plusieurs processus. Renvoie l'état, ou None si rien n'était à faire (tâche coupée à 0,
    mode portail, passage récent)."""
    intervalle = settings.audit_controle_s
    if intervalle <= 0 or settings.mode == modes.PORTAIL:
        return None
    db = portee_orm.session_systeme(SessionLocal, "contrôle automatique de l'audit log")
    try:
        dernier = _date(_lire(db).get("passe_at"))
    finally:
        db.close()
    marge = min(intervalle / 10, 60)
    if dernier is not None and (utcnow() - dernier).total_seconds() < intervalle - marge:
        return None
    return passe(SessionLocal, settings)


def reprendre(db: DbSession, acteur: str) -> dict:
    """Décision de l'exploitant après examen d'une rupture : la vérification repart d'un nouveau socle, posé
    maintenant. L'entrée `audit.controle_reprise` garde le numéro et le motif de la rupture ; elle sert de point de
    contrôle. Ce qui précède le socle n'est plus vérifié par la tâche (`keryx verify-audit` le relit toujours).
    Lève RepriseRefusee si aucune rupture n'est constatée."""
    etat = _lire(db)
    if etat.get("etat") != ROMPU:
        raise RepriseRefusee("Aucune rupture de l'audit log n'est constatée : rien à reprendre.")
    now = utcnow()
    e = audit.record(db, acteur, ACTION_REPRISE, "audit", str(etat.get("seq_defaut")), None,
                     {"seq": etat.get("seq_defaut"), "motif": etat.get("motif"), "rompu_depuis": etat.get("rompu_depuis")})
    # Les points de numéro égal ou supérieur désignent des entrées qui n'existent plus ou ont été remplacées.
    db.execute(delete(AuditControle).where(AuditControle.seq >= e.seq))
    db.add(AuditControle(seq=e.seq, sceau=e.hash, tete=e.prev_hash, created_at=now, origine="reprise", verifie_at=now))
    reprise = {"seq": etat.get("seq_defaut"), "motif": etat.get("motif"), "date": rfc3339(now), "acteur": acteur}
    etat.update(etat=INTEGRE, seq_defaut=None, motif=None, rompu_depuis=None, portee="reprise", passe_at=rfc3339(now),
                verifie_at=rfc3339(now), verifie_jusqua=e.seq, complete_at=rfc3339(now),
                socle={"seq": e.seq, "sceau": e.hash, "date": rfc3339(now)}, reprise=reprise)
    _ecrire(db, etat, acteur)
    return etat


# ---------------------------------------------------------------------------------------------- état affiché
def etat(db: DbSession, settings: Settings) -> dict:
    """État pour « État du système », lu dans la base : il vaut quel que soit le processus qui fait les passages.
    « en attente » : aucun passage encore ; « en retard » : le dernier passage date de plus de deux intervalles (tâche
    arrêtée ?) ; « rompu » l'emporte sur tout."""
    e = _lire(db)
    intervalle = settings.audit_controle_s if settings.mode != modes.PORTAIL else 0
    passe_at = _date(e.get("passe_at"))
    if e.get("etat") == ROMPU:
        resume = ROMPU
    elif passe_at is None:
        resume = "en attente" if intervalle > 0 else "coupé"
    elif intervalle > 0 and utcnow() - passe_at > timedelta(seconds=2 * intervalle + 600):
        resume = "en retard"
    else:
        resume = INTEGRE
    dernier = db.execute(select(AuditControle, Timestamp).outerjoin(Timestamp, Timestamp.id == AuditControle.timestamp_id)
                         .order_by(AuditControle.seq.desc()).limit(1)).first()
    point = None
    if dernier is not None:
        p, jeton = dernier
        point = {"seq": p.seq, "sceau": p.sceau, "valeur": f"{p.seq}:{p.sceau}", "date": rfc3339(p.created_at),
                 "origine": p.origine, "fichier": p.fichier_at is not None,
                 "horodatage": rfc3339(jeton.gen_time) if jeton is not None else None}
    portails = [{"client": cle, "seq": seq} for cle, seq in db.execute(
        select(Tenant.key, Portail.audit_rompu_seq).join(Tenant, Tenant.id == Portail.tenant_id)
        .where(Portail.audit_rompu_seq.is_not(None)).order_by(Tenant.key))]
    # Portails revenus en arrière (ADR-0048, section 16.4) : comptes à réactiver, ou second retour en arrière à
    # examiner (synchronisation arrêtée).
    from .synchro import comptes_a_reactiver
    revenus = []
    for p, cle in db.execute(select(Portail, Tenant.key).join(Tenant, Tenant.id == Portail.tenant_id)
                             .where(or_(Portail.recul_a_examiner.is_(True), Portail.recul_comptes.is_not(None)))
                             .order_by(Tenant.key)):
        n = len(comptes_a_reactiver(db, p))
        if p.recul_a_examiner or n:
            revenus.append({"client": cle, "date": rfc3339(p.recul_at), "a_examiner": bool(p.recul_a_examiner),
                            "comptes": n})
    return {
        "etat": resume, "tache": intervalle > 0, "intervalle_s": intervalle,
        "seq_defaut": e.get("seq_defaut"), "motif": e.get("motif"), "rompu_depuis": e.get("rompu_depuis"),
        "verifie_at": e.get("verifie_at"), "portee": e.get("portee"), "verifie_jusqua": e.get("verifie_jusqua"),
        "complete_at": e.get("complete_at"), "reprise": e.get("reprise"),
        "point": point, "points": db.scalar(select(func.count()).select_from(AuditControle)) or 0,
        "fichier": chemin_fichier(settings), "erreur_fichier": e.get("erreur_fichier"),
        "horodatage": bool(settings.tsa_url), "erreur_horodatage": e.get("erreur_horodatage"),
        "portails_rompus": portails,
        "portails_revenus": revenus,
    }
