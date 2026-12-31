"""Administration en ligne de commande (actions tracées dans le journal d'audit).

Exemples :
  python -m keryx.cli init-db
  python -m keryx.cli add-client ACME "ACME Industrie"
  python -m keryx.cli add-user sbenali "S. Benali" analyst --clients ACME
  python -m keryx.cli add-user admin "Administrateur" admin --activation   # premier compte : code d'activation
  python -m keryx.cli add-api-key ACME wazuh-manager-01
  python -m keryx.cli add-mitre --group authentication_failures T1110 "Brute Force" "Credential Access"
  python -m keryx.cli verify-audit [--checkpoint SEQ:SCEAU]
  python -m keryx.cli checkpoint             # sceau de tête à archiver hors de Keryx
  python -m keryx.cli controle-journal       # vérification automatique et point de contrôle, tout de suite
  python -m keryx.cli set-contacts ACME rssi@acme.example soc@acme.example
  python -m keryx.cli gen-key                # nouvelle KERYX_SECRET_KEY
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
import time

from sqlalchemy import select, text

from . import audit, portee, security
from .config import Settings, sans_taches_de_fond, url_migrations
from .db import Base, make_engine, make_session_factory
from .mitre import valid_technique
from .models import ROLES, ApiKey, MitreMapping, Tenant, User


def _session(settings: Settings):
    engine = make_engine(settings.database_url, settings=settings)
    if settings.auto_create_schema:
        Base.metadata.create_all(engine)
    return portee.session_systeme(make_session_factory(engine), "commande en ligne")


def _trace(db, settings: Settings, actor: str, action: str, details: dict) -> None:
    """Inscrit une opération d'exploitation (sauvegarde, restauration) au journal d'audit de l'instance courante.
    Une restauration peut être lancée sur une machine sans base Keryx (reprise après sinistre) : dans ce cas l'opération
    réussit quand même, et l'absence de trace est signalée au lieu de créer une base vide."""
    from sqlalchemy.exc import SQLAlchemyError
    url = settings.database_url
    try:
        if url.startswith("sqlite:///") and not os.path.isfile(url[len("sqlite:///"):]):
            raise FileNotFoundError(url)
        audit.record(db, actor, action, None, None, None, details)
        db.commit()
    except (SQLAlchemyError, OSError):
        db.rollback()
        print(f"Avertissement : « {action} » n'a pas pu être inscrite au journal d'audit (base de l'instance courante "
              "absente ou injoignable).", file=sys.stderr)


_OPEN: list = []   # sessions ouvertes par une commande, fermées à sa fin (utile quand main() est appelée dans un processus qui continue)


# Jeu de démonstration : alertes fictives (règles, agents et adresses inventés, plages d'adresses de documentation
# RFC 5737 pour l'extérieur), passées par la même ingestion que les vraies alertes. Niveau, règle, description, agent,
# adresse, importance de l'équipement, techniques MITRE fournies par la « règle ».
DEMO_ALERTS = [
    (7, "5503", "Échecs d'ouverture de session SSH en série", "srv-web-01", "10.20.1.15", "standard", ["T1110"]),
    (15, "100900", "Exfiltration corrélée vers une adresse externe", "srv-fichiers-02", "10.20.3.32", "standard", []),
    (9, "92201", "Exécution de PowerShell encodé depuis un processus Office", "pc-compta-07", "10.20.5.41", "standard", ["T1059.001"]),
    (7, "554", "Fichier ajouté dans un répertoire surveillé", "srv-web-01", "10.20.1.15", "standard", []),
    (10, "31151", "Balayage web : nombreuses erreurs 400 depuis une même source", "srv-web-01", "10.20.1.15", "standard", ["T1595"]),
    (7, "60122", "Échecs d'ouverture de session Windows en série", "srv-ad-01", "10.20.0.10", "vital", ["T1110.003"]),
    (7, "100210", "Accès à un partage RH en dehors du périmètre habituel", "srv-fichiers-02", "10.20.3.32", "sensible", []),
    (12, "52502", "Fichier reconnu malveillant par l'intégration antivirus", "pc-compta-07", "10.20.5.41", "sensible", ["T1204.002"]),
    (8, "5402", "Élévation de privilèges par sudo vers root", "srv-bdd-01", "10.20.2.20", "sensible", ["T1548.003"]),
    (10, "100320", "Désactivation de la journalisation d'audit", "srv-bdd-01", "10.20.2.20", "vital", ["T1562.001"]),
]


def _demo(db, settings, actor: str) -> int:
    from datetime import timedelta
    from .ids import utcnow
    from .ingest import AlertRejected, ingest_alert
    if db.scalars(select(Tenant).where(Tenant.key == "DEMO")).first() is not None:
        print("Le client DEMO existe déjà : rien n'a été créé (le supprimer d'abord pour recommencer).", file=sys.stderr)
        return 2
    tenant = Tenant(key="DEMO", name="Démonstration (données fictives)")
    db.add(tenant); db.flush()
    audit.record(db, actor, "client.create", "tenant", "DEMO", tenant.id, {"demo": True})
    start = utcnow() - timedelta(hours=6)
    refs = []
    for n, (level, rule_id, desc, agent, ip, imp, mitre) in enumerate(DEMO_ALERTS):
        when = start + timedelta(minutes=35 * n)
        alert = {
            "id": f"demo-{n + 1}", "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
            "rule": {"id": rule_id, "level": level, "description": desc, "groups": ["demo"],
                     **({"mitre": {"id": mitre, "tactic": [], "technique": []}} if mitre else {})},
            "agent": {"id": f"{90 + n:03d}", "name": agent, "ip": ip, "labels": {"importance": imp}},
            "location": "/var/log/demo.log", "decoder": {"name": "demo"},
            "data": {"srcip": "203.0.113.77"} if rule_id == "100900" else {},
            "full_log": "Données fictives : jeu de démonstration de Keryx.",
        }
        try:
            r = ingest_alert(db, settings, tenant, alert, actor)
        except AlertRejected as exc:
            db.rollback()
            print(f"Alerte de démonstration refusée : {exc}", file=sys.stderr)
            return 1
        if r.ticket is not None:
            refs.append(r.ticket.ref)
    db.commit()
    print(f"Client DEMO créé avec {len(refs)} incidents fictifs : {', '.join(refs)}.")
    print("Pour les voir : rattacher un compte d'analyste au client DEMO (Administration, Comptes).")
    return 0


def _marge(valeur: str) -> int:
    n = int(valeur)
    if not 0 <= n <= 1_000_000:
        raise argparse.ArgumentTypeError("entre 0 et 1 000 000")
    return n


INTERBLOCAGE = "40P01"      # SQLSTATE deadlock_detected : PostgreSQL a annulé la transaction, elle se refait telle quelle


def _avancer(rdb, settings: Settings, actor: str, marge: int | None, sauvegarde: str | None = None,
             motif: str = "restauration") -> bool:
    """Avance la numérotation d'une base restaurée ou promue, et l'inscrit dans son journal. Faux : à refaire, rien n'est écrit."""
    from sqlalchemy.exc import SQLAlchemyError

    from . import reprise
    if marge is None:
        marge = reprise.MARGE_BASCULE if motif == "bascule" else reprise.MARGE
    if settings.mode == "portail":
        print("Portail : les numéros de ticket viennent de la console, rien à avancer.")
        return True
    if marge == 0:
        print("Numérotation des tickets laissée telle quelle (--marge 0) : des numéros déjà notifiés peuvent resservir.")
        return True
    for essai in range(1, 6):
        try:
            faits = reprise.avancer_numerotation(rdb, actor, marge, sauvegarde, motif)
            rdb.commit()
            break
        except SQLAlchemyError as exc:
            rdb.rollback()
            croise = getattr(getattr(exc, "orig", None), "sqlstate", None) == INTERBLOCAGE
            if croise and essai < 5:
                time.sleep(0.2 * essai)
                continue
            if croise:
                print(f"Numérotation NON avancée : la base est trop occupée. Relancer « keryx apres-{motif} ».", file=sys.stderr)
                return False
            print(f"Numérotation NON avancée ({type(exc).__name__}) : base d'une version plus ancienne ? La migrer, puis lancer "
                  f"« keryx apres-{motif} » avant de rouvrir le service.", file=sys.stderr)
            return False
    print(f"Numérotation avancée de {marge} pour {len(faits)} client(s) : aucun numéro déjà notifié ne resservira."
          + "".join(f"\n  {cle} : prochain ticket {cle}-{apres}" for cle, (_, apres) in faits.items()))
    return True


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    finally:
        while _OPEN:
            _OPEN.pop().close()


def _main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="keryx")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db")
    c = sub.add_parser("add-client"); c.add_argument("key"); c.add_argument("name")
    sub.add_parser("purge", help="Supprime les alertes brutes arrivées en fin de rétention (--apply pour exécuter)").add_argument(
        "--apply", action="store_true")
    ex = sub.add_parser("export-client", help="Restitution : les données remises à un client, dans une archive ZIP (PDIS IV.5.2.b)")
    ex.add_argument("client"); ex.add_argument("out")
    de = sub.add_parser("destroy-client", help="Fin de prestation : détruit toutes les données d'un client (PDIS IV.5.2.f), "
                                               "après un export ; simulation sans --confirm")
    de.add_argument("client"); de.add_argument("--confirm", metavar="CLE", help="répéter la clé du client pour exécuter")
    de.add_argument("--pv", metavar="FICHIER", help="écrire le procès-verbal de destruction (JSON, PRIS VI.8.d)")
    sub.add_parser("backup", help="Sauvegarde chiffrée (base SQLite + pièces)").add_argument("out")
    r = sub.add_parser("restore", help="Restaure une sauvegarde dans un dossier vide et vérifie l'audit")
    r.add_argument("file"); r.add_argument("--to", required=True)
    r.add_argument("--pg-url", help="PostgreSQL : URL d'une base VIDE où restaurer (sauvegarde PostgreSQL)")
    r.add_argument("--marge", type=_marge, default=None, help="numéros de ticket sautés par client (1000 par défaut, 0 : aucun)")
    ar = sub.add_parser("apres-restauration", help="Base restaurée sans « keryx restore » (pg_restore, copie de disque) : "
                                                   "avance la numérotation des tickets de chaque client (ADR-0048)")
    ar.add_argument("--marge", type=_marge, default=None, help="numéros de ticket sautés par client (1000 par défaut)")
    ab = sub.add_parser("apres-bascule", help="PostgreSQL : après la promotion d'un réplica, avance la numérotation des "
                                               "tickets et inscrit la bascule au journal (ADR-0048, section 24)")
    ab.add_argument("--marge", type=_marge, default=None, help="numéros de ticket sautés par client (100 par défaut)")
    cb = sub.add_parser("copier-base", help="Copie une base Keryx (ex. SQLite d'un portail 0.14.0) dans la base "
                                            "KERYX_DATABASE_URL, vide et migrée au même niveau (ADR-0038)")
    cb.add_argument("source", help="URL de la base à copier, ex. sqlite:////data/keryx.db")
    rb = sub.add_parser("roles-base", help="PostgreSQL, rôles séparés (ADR-0045) : crée ou met à jour le rôle "
                        "applicatif de KERYX_DATABASE_URL avec le rôle propriétaire de KERYX_DATABASE_URL_MIGRATIONS, "
                        "et lui accorde ses droits ; à lancer avant « alembic upgrade head »")
    rb.add_argument("--etat", action="store_true", help="Contrôle seulement : rôles, droits et Row-Level Security")
    sub.add_parser("migrate-attachments", help="Copie les pièces du disque vers le stockage objet (KERYX_STORAGE=s3 à configurer), avec vérification").add_argument(
        "--dry-run", action="store_true")
    sub.add_parser("tsa-check", help="Essaie l'autorité d'horodatage configurée (demande, vérification, politique, certificat)")
    sub.add_parser("import-mitre", help="Importe le référentiel ATT&CK (fichier STIX 2.1)").add_argument("file")
    u = sub.add_parser("add-user")
    u.add_argument("username"); u.add_argument("display_name"); u.add_argument("role", choices=ROLES)
    u.add_argument("--clients", default="", help="clés clients séparées par des virgules")
    u.add_argument("--password-stdin", action="store_true",
                   help="lit le mot de passe sur l'entrée standard (sans terminal, par ex. depuis un script ou docker exec). "
                        "Sinon : variable d'environnement KERYX_NEW_PASSWORD, ou saisie interactive")
    u.add_argument("--activation", action="store_true",
                   help="compte à activer par son titulaire : le mot de passe est temporaire, un code d'activation "
                        "(usage unique, 72 h) est affiché une fois, le TOTP est enrôlé à la première connexion")
    k = sub.add_parser("add-api-key"); k.add_argument("client_key"); k.add_argument("name")
    m = sub.add_parser("add-mitre")
    g = m.add_mutually_exclusive_group(required=True)
    g.add_argument("--rule"); g.add_argument("--group")
    m.add_argument("technique"); m.add_argument("name", nargs="?", default=""); m.add_argument("tactic", nargs="?", default="")
    va = sub.add_parser("verify-audit"); va.add_argument("--checkpoint")
    sub.add_parser("checkpoint")
    cj = sub.add_parser("controle-journal", help="Journal d'audit : un passage de la vérification automatique, avec "
                                                 "point de contrôle si la chaîne est intègre (ADR-0007)")
    cj.add_argument("--reprendre", metavar="SEQ", type=int,
                    help="après examen d'une rupture : repartir d'un nouveau socle ; répéter le numéro de l'entrée en défaut")
    sc = sub.add_parser("set-contacts"); sc.add_argument("client_key"); sc.add_argument("emails", nargs="*")
    sub.add_parser("gen-key")
    sub.add_parser("cle-acceptee", help="Déclare la clé maîtresse actuelle comme celle de cette base, après un changement voulu "
                                         "(ADR-0048, section 27) ; inscrit au journal d'audit")
    wk = sub.add_parser("worker", help="Exécute les tâches de fond hors du processus de l'API (ADR-0043 ; "
                                       "KERYX_TACHES=worker) : notifications, astreinte, synchronisation des "
                                       "portails, analyse par le modèle, export du journal")
    wk.add_argument("--une-fois", action="store_true", help="un passage de chaque tâche, puis s'arrête")
    wk.add_argument("--seulement", action="append", metavar="TACHE", help="seulement cette tâche (à répéter)")
    wk.add_argument("--etat", action="store_true", help="état des tâches lu dans la base ; code 1 si l'une est en "
                                                        "retard (sonde du conteneur)")
    tl = sub.add_parser("travailleur-llm", help="Traite la file d'analyses du modèle de langage local, une à la fois "
                                                "(ADR-0039 ; KERYX_LLM_ACTIF=true). Équivaut à : worker --seulement "
                                                "analyse-llm")
    tl.add_argument("--une-fois", action="store_true", help="vide la file puis s'arrête")
    al = sub.add_parser("analyser-llm", help="Met en file l'analyse des plus anciens tickets ouverts sans analyse "
                                            "(ADR-0039 ; KERYX_LLM_ACTIF=true)")
    al.add_argument("--nombre", type=int, default=10, help="nombre de tickets (10 par défaut)")
    al.add_argument("--client", help="clé du client")
    al.add_argument("--ref", help="un ticket précis, par sa référence")
    al.add_argument("--refaire", action="store_true", help="y compris les tickets déjà analysés (nouvelle version)")
    al.add_argument("--criticite", action="append", choices=("Critique", "Élevée", "Moyenne", "Faible"),
                    help="seulement cette criticité initiale (à répéter pour plusieurs)")
    fl = sub.add_parser("file-llm", help="File d'analyses du modèle local : état, suspendre, reprendre ou annuler les analyses "
                                        "en attente (ADR-0039)")
    g = fl.add_mutually_exclusive_group()
    g.add_argument("--suspendre", action="store_true", help="met de côté les analyses en attente (réversible)")
    g.add_argument("--reprendre", action="store_true", help="remet en attente les analyses suspendues")
    g.add_argument("--annuler", action="store_true", help="abandonne les analyses en attente ou suspendues")
    fl.add_argument("--origine", help="seulement les analyses demandées par cet acteur ou ce préfixe (ex. cli:)")
    # Portail séparé par client (ADR-0027, ADR-0037)
    pk = sub.add_parser("pki", help="Autorité interne de synchronisation console et portails (TLS mutuel)")
    pk.add_argument("action", choices=("init", "console", "portail"))
    pk.add_argument("dossier")
    pk.add_argument("client", nargs="?", help="clé du client (action portail)")
    po = sub.add_parser("portail", help="Outils d'un portail : clé de scellement de son journal, à déclarer dans la console")
    po.add_argument("action", choices=("cle-audit",))
    sub.add_parser("portail-serve", help="Portail : sert l'interface du client et l'interface de synchronisation (TLS mutuel)")
    dp = sub.add_parser("declarer-portail", help="Console : déclare le portail séparé d'un client")
    dp.add_argument("client_key"); dp.add_argument("url", help="interface de synchronisation, https://…:8443")
    dp.add_argument("adresse", help="adresse du portail pour les personnes du client")
    dp.add_argument("--cle-audit", help="clé de scellement du journal du portail (keryx portail cle-audit)")
    rp = sub.add_parser("reinitialiser-portail", help="Console : portail réinstallé sur une base neuve, tout lui sera "
                                                       "renvoyé au prochain cycle (ADR-0037, reprise d'un portail)")
    rp.add_argument("client_key")
    rp.add_argument("--confirm", metavar="CLE", required=True, help="répéter la clé du client")
    rp.add_argument("--cle-audit", help="clé de scellement du portail réinstallé (keryx portail cle-audit)")
    sy = sub.add_parser("synchroniser", help="Console : un cycle de synchronisation de chaque portail actif")
    sy.add_argument("--complet", action="store_true", help="compare toute la projection (sinon : les changements)")
    rf = sub.add_parser("rafales", help="Compte les rafales de tickets : plus de 20 tickets d'une règle chez un client en 10 minutes")
    rf.add_argument("--jours", type=int, default=90)
    sub.add_parser("demo", help="Crée le client DEMO et dix incidents fictifs, pour essayer Keryx sans Wazuh")
    dt = sub.add_parser("deploiement", help="Fichier deploiement.toml : contrôler la topologie et le dimensionnement, ou en "
                                            "tirer le fichier Compose d'une machine (docs/deploiement-fichier.md)")
    dt.add_argument("action", choices=("verifier", "rendre"))
    dt.add_argument("fichier", help="deploiement.toml")
    dt.add_argument("--machine", help="rendre : nom de la machine")
    dt.add_argument("--noms-env", help="fichier des noms de variables présents dans .env (les noms seulement, un par ligne) : "
                                       "refuse un réglage écrit aux deux endroits")
    args = p.parse_args(argv)

    if args.cmd == "deploiement":
        return _deploiement(args)
    if args.cmd == "gen-key":
        print(security.new_secret_key())
        return 0

    if args.cmd == "pki":
        return _pki(args)
    if args.cmd == "portail-serve":
        return _portail_serve()
    if args.cmd == "portail":
        import base64
        st = Settings()
        if st.mode != "portail":
            print("À lancer sur un portail (KERYX_MODE=portail).", file=sys.stderr)
            return 2
        print(base64.b64encode(audit.cle_scellement(st.secret_key)).decode())
        return 0

    if args.cmd == "roles-base":
        return _roles_base(Settings(), args.etat)

    if args.cmd == "copier-base":
        from . import copie_base
        st = Settings()
        audit.configure(st.secret_key)          # même clé que la source : le journal copié est vérifié
        try:
            # Rôles séparés (ADR-0045) : la copie remet aussi les séquences à niveau, ce que seul le rôle
            # propriétaire peut faire.
            copies = copie_base.copier(args.source, url_migrations(st))
        except copie_base.CopieError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        cdb = _session(st)
        _trace(cdb, st, f"cli:{os.environ.get('USER', 'admin')}", "base.copie",
               {"source": args.source.rsplit("/", 1)[-1], "lignes": sum(copies.values()), "tables": len(copies)})
        cdb.close()
        print(f"{sum(copies.values())} lignes copiées ({len(copies)} tables) ; journal d'audit vérifié.")
        return 0

    settings = Settings()
    box = security.SecretBox(settings.secret_key)
    audit.configure(settings.secret_key)
    db = _session(settings)
    _OPEN.append(db)
    actor = f"cli:{os.environ.get('USER', 'admin')}"

    if args.cmd == "analyser-llm":
        if not settings.llm_actif:
            print("Analyse par modèle local désactivée : KERYX_LLM_ACTIF=true pour l'activer.", file=sys.stderr)
            return 2
        from . import analyse_llm
        mis = analyse_llm.mettre_en_file_les_premiers(db, args.nombre, actor, args.client, args.ref, args.refaire,
                                                  args.criticite)
        db.commit()
        for t, a in mis:
            print(f"{t.ref} : analyse n°{a.version} en file")
        print(f"{len(mis)} ticket(s) mis en file.")
        return 0

    if args.cmd == "file-llm":
        from . import analyse_llm
        for flag, fonction, verbe in ((args.suspendre, analyse_llm.suspendre, "suspendue(s)"),
                                      (args.reprendre, analyse_llm.reprendre, "remise(s) en attente"),
                                      (args.annuler, analyse_llm.annuler, "annulée(s)")):
            if flag:
                n = fonction(db, args.origine)
                db.commit()
                print(f"{n} analyse(s) {verbe}.")
        etat = analyse_llm.compter(db)
        print("File : " + (", ".join(f"{k} {v}" for k, v in sorted(etat.items())) or "vide"))
        return 0

    if args.cmd == "travailleur-llm":
        if not settings.llm_actif:
            print("Analyse par modèle local désactivée : KERYX_LLM_ACTIF=true pour l'activer.", file=sys.stderr)
            return 2
        from . import analyse_llm
        try:
            analyse_llm.verifier_reglage(settings)
        except analyse_llm.AdresseModeleRefusee as exc:
            print(str(exc), file=sys.stderr)
            return 2
        # Même exécuteur que `keryx worker`, limité à l'analyse : bail de la tâche, arrêt propre sur SIGTERM. La
        # commande reste pour les installations qui l'emploient ; elle tourne même avec KERYX_LLM_POLL_S=0.
        db.close()
        code = _worker(settings, seulement=["analyse-llm"], une_fois=args.une_fois, forcer=True)
        return 0 if args.une_fois else code

    if args.cmd == "cle-acceptee":
        from . import instances
        change = instances.accepter_cle(db, settings, actor)
        print("Clé maîtresse déclarée pour cette base." if change else "Cette clé était déjà celle de la base.")
        return 0

    if args.cmd == "worker":
        db.close()
        if args.etat:
            return _worker_etat(settings)
        return _worker(settings, seulement=args.seulement, une_fois=args.une_fois)

    if args.cmd == "declarer-portail":
        import base64
        import binascii
        from urllib.parse import urlsplit
        from .models import Portail
        if settings.mode != "console":
            print("À lancer sur une console (KERYX_MODE=console).", file=sys.stderr)
            return 2
        t = db.scalars(select(Tenant).where(Tenant.key == args.client_key.upper())).first()
        if t is None:
            print(f"Client inconnu : {args.client_key}", file=sys.stderr)
            return 2
        if db.scalars(select(Portail).where(Portail.tenant_id == t.id)).first():
            print("Ce client a déjà un portail (le modifier dans Administration > Portails).", file=sys.stderr)
            return 2
        # Interface de synchronisation : HTTPS seulement. Adresse du portail : HTTPS en production ; HTTP accepté
        # pour un essai local, comme l'adresse publique de l'instance.
        if urlsplit(args.url).scheme != "https" or urlsplit(args.adresse).scheme not in ("https", "http"):
            print("Adresses attendues : https://… (synchronisation) et l'adresse du portail.", file=sys.stderr)
            return 2
        p = Portail(tenant_id=t.id, url=args.url.rstrip("/"), adresse=args.adresse.rstrip("/"))
        db.add(p); db.flush()
        if args.cle_audit:
            try:
                cle = base64.b64decode(args.cle_audit.strip(), validate=True)
            except (binascii.Error, ValueError):
                cle = b""
            if len(cle) != 32:
                print("Clé de scellement attendue : 32 octets en base64.", file=sys.stderr)
                return 2
            p.cle_audit = box.encrypt(base64.b64encode(cle).decode(), f"portail_audit:{p.id}")
        audit.record(db, actor, "portail.declare", "tenant", t.key, t.id,
                     {"url": p.url, "adresse": p.adresse, "cle_audit": bool(p.cle_audit)})
        db.commit()
        print(f"Portail de {t.key} déclaré : {p.url} ({'journal vérifié' if p.cle_audit else 'journal non vérifié'}).")
        return 0

    if args.cmd == "reinitialiser-portail":
        import base64
        import binascii
        from . import synchro
        from .models import Portail
        if settings.mode != "console":
            print("À lancer sur une console (KERYX_MODE=console).", file=sys.stderr)
            return 2
        t = db.scalars(select(Tenant).where(Tenant.key == args.client_key.upper())).first()
        p = db.scalars(select(Portail).where(Portail.tenant_id == t.id)).first() if t else None
        if p is None:
            print(f"Aucun portail déclaré pour {args.client_key}.", file=sys.stderr)
            return 2
        if args.confirm.strip().upper() != t.key:
            print("Répéter la clé du client avec --confirm pour réinitialiser son portail.", file=sys.stderr)
            return 2
        if args.cle_audit:
            try:
                cle = base64.b64decode(args.cle_audit.strip(), validate=True)
            except (binascii.Error, ValueError):
                cle = b""
            if len(cle) != 32:
                print("Clé de scellement attendue : 32 octets en base64.", file=sys.stderr)
                return 2
            p.cle_audit = box.encrypt(base64.b64encode(cle).decode(), f"portail_audit:{p.id}")
        comptes = synchro.reinitialiser(db, p)
        audit.record(db, actor, "portail.reinitialiser", "tenant", t.key, t.id,
                     {"generation": p.generation, "cle_audit": bool(args.cle_audit), "comptes_a_reactiver": len(comptes)})
        db.commit()
        print(f"Portail de {t.key} réinitialisé (installation n° {p.generation}) : tout lui sera renvoyé au prochain "
              f"cycle (ou : keryx synchroniser --complet).")
        if comptes:
            print("Comptes à réactiver (nouveau code d'activation) : " + ", ".join(comptes))
        return 0

    if args.cmd == "synchroniser":
        if settings.mode != "console":
            print("À lancer sur une console (KERYX_MODE=console).", file=sys.stderr)
            return 2
        from . import synchro
        from .api import create_app
        from .models import Portail
        # Une commande ne démarre aucune tâche de fond, analyse par le modèle local comprise.
        app = create_app(sans_taches_de_fond(settings))
        from . import taches
        code = 0
        portails = [(p.id, db.get(Tenant, p.tenant_id).key)
                    for p in db.scalars(select(Portail).where(Portail.actif.is_(True))).all()]
        db.rollback()
        app.state.taches.nommer("cli")
        try:
            # Sous le bail de la tâche de synchronisation : la commande ne croise jamais un passage du worker ou de l'API.
            with app.state.taches.exclusif(taches.SYNCHRO, attente_s=120):
                for pid, cle in portails:
                    r = synchro.synchroniser(app, app.state.SessionLocal, app.state.settings, app.state.box, pid,
                                             complet=True if args.complet else None)
                    print(f"{cle} : " + ("réussi" if r["ok"] else f"échec ({r.get('erreur')})")
                          + f", {r.get('envoyes', 0)} envoyé(s), {r.get('retires', 0)} retiré(s), {r.get('saisies', 0)} saisie(s)")
                    code = code if r["ok"] else 1
        except taches.Occupee:
            print("Une synchronisation est déjà en cours dans un autre processus : réessayer dans un instant.",
                  file=sys.stderr)
            return 1
        return code

    if args.cmd == "init-db":
        print("Base initialisée :", settings.database_url)
        return 0

    if args.cmd == "add-client":
        key = args.key.upper()
        if not key.isalnum() or len(key) > 16:
            print("La clé client doit être alphanumérique (16 caractères max).", file=sys.stderr)
            return 2
        t = Tenant(key=key, name=args.name)
        db.add(t); db.flush()
        audit.record(db, actor, "client.create", "tenant", key, t.id)
        db.commit()
        print(f"Client {key} créé.")
        return 0

    if args.cmd == "add-user":
        # Console à portails séparés (ADR-0037) : un compte client n'a aucun secret dans la console. Il est créé à
        # activer ; son code d'activation sert de mot de passe temporaire sur son portail.
        client_console = settings.mode == "console" and args.role == "client"
        if client_console:
            args.activation, args.password_stdin = True, False
            os.environ["KERYX_NEW_PASSWORD"] = os.environ.get("KERYX_NEW_PASSWORD") or "inutilise-sur-une-console"
        if args.password_stdin:
            password = sys.stdin.readline().rstrip("\r\n")
        else:
            password = os.environ.get("KERYX_NEW_PASSWORD") or ""
            if not password:
                if not sys.stdin.isatty():
                    print("Aucun terminal pour saisir le mot de passe : utilisez la variable d'environnement "
                          "KERYX_NEW_PASSWORD ou l'option --password-stdin.", file=sys.stderr)
                    return 2
                password = getpass.getpass("Mot de passe (12 caractères min.) : ")
        if not password:
            print("Mot de passe vide.", file=sys.stderr)
            return 2
        tenants = []
        for key in filter(None, (x.strip().upper() for x in args.clients.split(","))):
            t = db.scalars(select(Tenant).where(Tenant.key == key)).first()
            if t is None:
                print(f"Client inconnu : {key}", file=sys.stderr)
                return 2
            tenants.append(t)
        if args.role == "client" and len(tenants) != 1:
            print("Un compte Client doit être rattaché à exactement un client.", file=sys.stderr)
            return 2
        if args.role == "admin" and tenants:
            print("Un compte Admin n'est rattaché à aucun client (séparation admin / opérateurs).", file=sys.stderr)
            return 2
        if db.scalars(select(User).where(User.username == args.username)).first() is not None:
            print(f"L'identifiant {args.username} existe déjà.", file=sys.stderr)
            return 2
        if args.activation:
            # Même parcours qu'un compte créé dans l'interface (routes_admin.users_create) : aucun secret TOTP n'est
            # généré ni affiché ici, le titulaire l'enrôle dans son navigateur et choisit son mot de passe.
            from datetime import timedelta
            from .ids import utcnow
            code = security.new_activation_code()
            from .projection import INUTILISABLE
            user = User(username=args.username, display_name=args.display_name, role=args.role,
                        password_hash=INUTILISABLE if client_console else security.hash_password(password),
                        totp_secret="", recovery_codes=[], enrolled=False, enroll_code_hash=security.sha256(code),
                        enroll_code_expires=utcnow() + timedelta(hours=72), activation_gen=1 if client_console else 0,
                        tenants=tenants)
            db.add(user); db.flush()
            audit.record(db, actor, "user.create", "user", user.id, None,
                         {"role": args.role, "clients": [t.key for t in tenants], "activation": "cli"})
            db.commit()
            print(f"Utilisateur {args.username} créé ({args.role}), à activer à la première connexion.")
            print(f"Code d'activation (affiché une seule fois, valable 72 h) :\n  {code}")
            return 0
        secret = security.new_totp_secret()
        plain_codes, hashed_codes = security.new_recovery_codes()
        user = User(username=args.username, display_name=args.display_name, role=args.role,
                    password_hash=security.hash_password(password), totp_secret="",
                    recovery_codes=hashed_codes, tenants=tenants)
        db.add(user); db.flush()
        user.totp_secret = box.encrypt(secret, f"totp:{user.id}")
        audit.record(db, actor, "user.create", "user", user.id, None, {"role": args.role,
                                                                        "clients": [t.key for t in tenants]})
        db.commit()
        print(f"Utilisateur {args.username} créé ({args.role}).")
        print("À enregistrer dans l'application d'authentification (une seule fois) :")
        print("  ", security.totp_uri(secret, args.username))
        print("Codes de secours (affichés une seule fois) :")
        for code in plain_codes:
            print("  ", code)
        return 0

    if args.cmd == "demo":
        return _demo(db, settings, actor)

    if args.cmd == "add-api-key":
        t = db.scalars(select(Tenant).where(Tenant.key == args.client_key.upper())).first()
        if t is None:
            print("Client inconnu.", file=sys.stderr)
            return 2
        key, prefix, digest = security.new_api_key()
        db.add(ApiKey(tenant_id=t.id, name=args.name, prefix=prefix, key_hash=digest))
        audit.record(db, actor, "apikey.create", "tenant", t.key, t.id, {"name": args.name, "prefix": prefix})
        db.commit()
        print(f"Clé d'ingestion pour {t.key} (affichée une seule fois) :\n  {key}")
        return 0

    if args.cmd == "add-mitre":
        if not valid_technique(args.technique):
            print("Identifiant MITRE invalide (ex. T1110 ou T1543.003).", file=sys.stderr)
            return 2
        db.add(MitreMapping(rule_id=args.rule, rule_group=args.group, technique_id=args.technique,
                            technique_name=args.name, tactic=args.tactic, created_by=actor))
        audit.record(db, actor, "mitre.mapping_create", None, args.technique, None,
                     {"rule": args.rule, "group": args.group})
        db.commit()
        print("Correspondance ajoutée.")
        return 0

    if args.cmd == "set-contacts":
        t = db.scalars(select(Tenant).where(Tenant.key == args.client_key.upper())).first()
        if t is None:
            print("Client inconnu.", file=sys.stderr)
            return 2
        emails = [e for e in args.emails if "@" in e and len(e) <= 254]
        t.contact_emails = emails
        audit.record(db, actor, "client.contacts", "tenant", t.key, t.id, {"count": len(emails)})
        db.commit()
        print(f"{len(emails)} contact(s) enregistré(s) pour {t.key}.")
        return 0

    if args.cmd == "backup":
        from . import backup
        try:
            info = backup.create(settings.database_url, None if settings.storage_backend == "s3" else settings.attachments_dir,
                                 settings.secret_key, args.out)
        except backup.BackupError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        # Tracée après coup : la sauvegarde elle-même ne contient donc pas cette entrée.
        _trace(db, settings, actor, "backup.create", {"fichier": os.path.basename(args.out), "fichiers": info["files"]})
        print(f"Sauvegarde chiffrée écrite dans {args.out} ({info['files']} fichiers). Conserver KERYX_SECRET_KEY à part.")
        if settings.storage_backend == "s3":
            print("Les pièces sont dans le stockage objet : à sauvegarder avec les outils du serveur d'objets (réplication, versions).")
        return 0

    if args.cmd == "restore":
        from . import backup
        try:
            info = backup.restore(args.file, settings.secret_key, args.to, pg_restore_url=args.pg_url)
        except backup.BackupError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        # Tracée dans le journal de l'instance courante (KERYX_DATABASE_URL). La base restaurée, une fois sa chaîne
        # vérifiée, reçoit seulement l'avance de sa numérotation (keryx/reprise.py).
        details = {"fichier": os.path.basename(args.file), "fichiers": info["files"], "postgres": bool(info["postgres"])}
        if info["postgres"] and not args.pg_url:
            _trace(db, settings, actor, "backup.restore", {**details, "base_restauree": False})
            print(f"Sauvegarde PostgreSQL extraite dans {args.to}. Restaurer avec : pg_restore --no-owner -d <base vide> "
                  f"{args.to}/keryx.pgdump (ou relancer avec --pg-url), puis lancer « keryx apres-restauration » sur cette base.")
            return 0
        restored = Settings(database_url=args.pg_url if info["postgres"] else f"sqlite:///{args.to}/keryx.db",
                            secret_key=settings.secret_key)
        rdb = _session(restored)
        _OPEN.append(rdb)
        ok, bad = audit.verify_chain(rdb)
        rdb.rollback()
        _trace(db, settings, actor, "backup.restore", {**details, "base_restauree": True, "chaine_audit_integre": ok})
        print(f"Restauration dans {args.to} : {info['files']} fichiers, empreintes vérifiées. "
              + ("Chaîne d'audit intègre." if ok else f"CHAÎNE D'AUDIT ROMPUE à l'entrée {bad}."))
        if not ok:
            print("Numérotation NON avancée : rien n'est ajouté à un journal rompu. Après examen, « keryx apres-restauration ».",
                  file=sys.stderr)
            return 1
        return 0 if _avancer(rdb, settings, actor, args.marge, info["created_at"]) else 1

    if args.cmd == "rafales":
        from . import rafales
        lignes = rafales.mesurer(db, max(1, args.jours))
        for x in lignes:
            minutes = int((x["fin"] - x["debut"]).total_seconds() // 60)
            print(f"{x['debut']:%Y-%m-%d %H:%M} UTC  {x['client']}  règle {x['rule_id']}  {x['tickets']} tickets en {minutes} min")
        print(f"{len(lignes)} rafale(s) en {max(1, args.jours)} jour(s).")
        return 0

    if args.cmd in ("apres-restauration", "apres-bascule"):
        if args.cmd == "apres-bascule":
            if db.get_bind().dialect.name != "postgresql":
                print("Sans objet : cette base n'est pas PostgreSQL.", file=sys.stderr)
                return 2
            if db.scalar(text("SELECT pg_is_in_recovery()")):
                print("Ce serveur est encore un réplica (lecture seule) : le promouvoir d'abord, puis relancer.", file=sys.stderr)
                return 1
        ok, bad = audit.verify_chain(db)
        db.rollback()
        if not ok:
            print(f"CHAÎNE D'AUDIT ROMPUE à l'entrée {bad}. Numérotation NON avancée : rien n'est ajouté à un journal rompu.", file=sys.stderr)
            return 1
        return 0 if _avancer(db, settings, actor, args.marge, motif=args.cmd.removeprefix("apres-")) else 1

    if args.cmd == "migrate-attachments":
        from sqlalchemy import select as _select
        from . import attachments as att
        from .models import Attachment
        from .s3store import StorageError
        if settings.storage_backend != "s3":
            print("Configurer d'abord KERYX_STORAGE=s3 et KERYX_S3_* (destination).", file=sys.stderr)
            return 2
        objects = att.object_store(settings)
        done = already = missing = failed = 0
        # Tout contenu encore présent est migré : pièces conservées ET restituées (une pièce restituée garde son contenu
        # jusqu'à sa destruction, qui doit le retrouver dans le stockage objet). Seules les pièces détruites sont écartées.
        rows = db.scalars(_select(Attachment).where(Attachment.storage_name.is_not(None), Attachment.lifecycle != "detruit")).all()
        db.commit()  # fin de la transaction de lecture : la copie ne bloque pas les écritures de l'application (SQLite)
        for a in rows:
            quarantined = att.isole(a.scan_status)
            path = att._path(settings, a.storage_name, quarantined)
            key = att._object_key(objects, a.storage_name, quarantined)
            try:
                try:
                    with open(path, "rb") as f:
                        content = f.read()
                except FileNotFoundError:
                    # Absent du disque : « déjà migré » seulement si l'objet existe vraiment ; sinon le contenu est perdu.
                    if objects.exists(key):
                        already += 1
                    else:
                        missing += 1
                        print(f"MANQUANT {a.id} ({a.filename}) : ni sur le disque ni dans le stockage objet", file=sys.stderr)
                    continue
                if not args.dry_run:
                    objects.put(key, content)
                    if objects.get(key) != content:      # relecture : l'objet déchiffré doit être identique au fichier
                        raise StorageError("relecture différente")
                done += 1
            except (StorageError, OSError) as exc:        # OSError : fichier illisible, ou objet introuvable à la relecture
                failed += 1
                print(f"ÉCHEC {a.id} ({a.filename}) : {exc}", file=sys.stderr)
        audit.record(db, actor, "attachments.migrate", None, None, None,
                     {"copiees": done, "deja_migrees": already, "manquantes": missing, "echecs": failed,
                      "simulation": bool(args.dry_run)})
        db.commit()
        print(f"{done} pièce(s) copiée(s){' (simulation)' if args.dry_run else ' et relue(s)'}, {already} déjà migrée(s), "
              f"{missing} manquante(s), {failed} en échec. "
              "Les fichiers du disque ne sont PAS supprimés : les garder jusqu'à validation.")
        return 1 if failed or missing else 0

    if args.cmd == "tsa-check":
        from . import timestamping as ts
        if not settings.tsa_url:
            print("KERYX_TSA_URL non défini.", file=sys.stderr)
            return 2
        msg = ts.message_for("essai", "tsa-check", "00" * 32)
        try:
            with ts.make_client(settings) as http:
                r = ts.stamp(settings.tsa_url, msg, settings.tsa_ca_file, http=http, policy_oid=settings.tsa_policy_oid)
            when = ts.verify(r["token"], msg, settings.tsa_ca_file, settings.tsa_policy_oid)
        except ts.TimestampError as exc:
            print(f"ÉCHEC : {exc}", file=sys.stderr)
            return 1
        print(f"OK : horodatage obtenu et vérifié (chaîne jusqu'aux certificats de KERYX_TSA_CA_FILE).\n"
              f"  Heure attestée : {when.isoformat()}\n  Série          : {r['serial']}\n  Politique (OID): {r['policy']}\n"
              f"  Autorité       : {settings.tsa_url}\n  Taille du jeton: {len(r['token'])} octets")
        if not settings.tsa_policy_oid:
            print("  Conseil : fixer KERYX_TSA_POLICY_OID à l'OID ci-dessus (celui que le prestataire annonce pour son service qualifié).")
        return 0

    if args.cmd in ("export-client", "destroy-client"):
        from . import restitution
        tenant = db.scalars(select(Tenant).where(Tenant.key == args.client.upper())).first()
        if tenant is None:
            print(f"Client inconnu : {args.client}", file=sys.stderr)
            return 1
        if args.cmd == "export-client":
            content, digest = restitution.export_bytes(db, settings, tenant, actor)
            fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(content)
            db.commit()
            print(f"Export de {tenant.key} : {args.out} ({len(content)} octets, SHA-256 {digest})")
            return 0
        execute = args.confirm == tenant.key
        pv = restitution.proces_verbal(db, tenant)
        # Le fichier du procès-verbal est créé AVANT la destruction : si le chemin est inutilisable (fichier déjà
        # présent, dossier absent, droits), rien n'est détruit ; après coup, le relevé ne pourrait plus être refait.
        fd_pv = None
        if args.pv:
            try:
                fd_pv = os.open(args.pv, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except OSError as exc:
                print(f"Procès-verbal impossible à créer ({args.pv} : {exc.strerror}) : rien n'a été détruit.",
                      file=sys.stderr)
                return 1
        try:
            comptes = restitution.destroy_client(db, settings, tenant, actor, dry_run=not execute)
        except ValueError as exc:
            if fd_pv is not None:
                os.close(fd_pv)
                os.unlink(args.pv)
            print(str(exc), file=sys.stderr)
            return 1
        if execute:
            db.commit()
        if fd_pv is not None:
            import json as _json
            from .ids import rfc3339 as _rfc, utcnow as _now
            pv.update({"detruit": execute, "date": _rfc(_now()) if execute else None, "par": actor, "comptes": comptes,
                       "mode": ("suppression en base des données du client et des fichiers des pièces (disque ou "
                                "stockage objet) ; comptes Client désactivés ; journal d'audit conservé (références "
                                "seulement)") if execute else "simulation : rien n'a été détruit"})
            with os.fdopen(fd_pv, "w", encoding="utf-8") as f:
                _json.dump(pv, f, ensure_ascii=False, indent=1)
            print(f"Procès-verbal : {args.pv}")
        for k, v in comptes.items():
            print(f"{k} : {v}")
        print("Données détruites." if execute else f"Simulation : relancer avec --confirm {tenant.key} pour détruire.")
        return 0
    if args.cmd == "purge":
        from . import retention
        from .ids import utcnow
        report = retention.run(db, settings, utcnow(), actor=actor, dry_run=not args.apply)
        if args.apply:
            db.commit()
        for r in report:
            if r.get("conserve"):
                print(f"{r['client']} : contexte conservé toute la prestation (PDIS IV.5.3.6), aucune purge")
                continue
            if r["months"] is None:
                print(f"Serveurs Wazuh partagés : {r['ecartees']} alerte(s) écartée(s) arrivée(s) au bout de leur durée"
                      + ("" if args.apply else " [simulation]"))
                continue
            print(f"{r['client']} : {r['alerts']} alerte(s) brute(s) antérieure(s) au {r['before']} ({r['months']} mois)"
                  + ("" if args.apply else " [simulation]"))
        return 0

    if args.cmd == "import-mitre":
        import json
        from . import mitre_stix
        with open(args.file, encoding="utf-8") as f:
            added, updated = mitre_stix.import_bundle(db, json.load(f))
        audit.record(db, actor, "mitre.import", None, None, None, {"ajoutees": added, "mises_a_jour": updated})
        db.commit()
        print(f"{added} technique(s) ajoutée(s), {updated} mise(s) à jour.")
        return 0

    if args.cmd == "checkpoint":
        seq, seal = audit.head(db)
        print(f"{seq}:{seal}")
        return 0

    if args.cmd == "controle-journal":
        from . import controle_audit
        if args.reprendre is not None:
            constate = controle_audit.etat(db, settings)
            if constate["etat"] != controle_audit.ROMPU or constate["seq_defaut"] != args.reprendre:
                db.rollback()
                print("Aucune rupture constatée à cette entrée : rien n'est changé. État actuel : "
                      f"{constate['etat']}" + (f", entrée {constate['seq_defaut']}." if constate["seq_defaut"] else "."),
                      file=sys.stderr)
                return 2
            repris = controle_audit.reprendre(db, actor)
            db.commit()
            print(f"Reprise inscrite au journal (entrée {repris['socle']['seq']}) : la vérification automatique repart "
                  "de ce point. Ce qui le précède n'est plus relu par la tâche.")
            return 0
        db.rollback()
        r = controle_audit.passe(make_session_factory(db.get_bind()), settings)
        if r["etat"] == controle_audit.ROMPU:
            print(f"Chaîne d'audit ROMPUE à l'entrée {r['seq_defaut']} ({r['motif']}).")
            return 1
        constate = controle_audit.etat(db, settings)
        point = constate["point"]
        print(f"Chaîne d'audit intègre (vérification {r['portee']}, jusqu'à l'entrée {r['verifie_jusqua']})."
              + (f" Dernier point de contrôle : {point['valeur']}" if point else " Journal vide : aucun point de contrôle."))
        for cle, quoi in (("erreur_fichier", "Fichier externe"), ("erreur_horodatage", "Horodatage RFC 3161")):
            if r.get(cle):
                print(f"{quoi} : {r[cle]}", file=sys.stderr)
        return 0

    if args.cmd == "verify-audit":
        cp = None
        if args.checkpoint:
            seq, _, seal = args.checkpoint.partition(":")
            cp = (int(seq), seal)
        ok, bad = audit.verify_chain(db, cp)
        print("Chaîne d'audit intègre." if ok else f"Chaîne d'audit ROMPUE à l'entrée {bad}.")
        return 0 if ok else 1
    return 1


def _deploiement(args) -> int:
    """Sortie standard : le fichier Compose seul, à rediriger. Messages : sortie d'erreur."""
    from . import deploiement
    try:
        with open(args.fichier, encoding="utf-8") as f:
            d = deploiement.lire(f.read())
        noms = []
        if args.noms_env:
            with open(args.noms_env, encoding="utf-8") as f:
                noms = f.read().splitlines()
        if any("=" in n for n in noms):
            print("--noms-env : des noms seulement, sans valeur (cut -d= -f1 .env).", file=sys.stderr)
            return 2
        doubles = deploiement.en_double(d, noms)
        if doubles:
            raise deploiement.DeploiementInvalide([f"{n} : réglé aussi dans .env, l'y retirer." for n in doubles])
        if args.action == "rendre" and not args.machine:
            print("rendre : préciser --machine.", file=sys.stderr)
            return 2
        sortie = deploiement.rendre(d, args.machine) if args.action == "rendre" else None
    except (OSError, UnicodeDecodeError) as exc:
        print(f"Fichier illisible : {exc}", file=sys.stderr)
        return 2
    except deploiement.DeploiementInvalide as exc:
        for x in exc.erreurs:
            print(f"ERREUR  {x}", file=sys.stderr)
        return 1
    for x in d.avertissements:
        print(f"ATTENTION  {x}", file=sys.stderr)
    if sortie is None:
        print(f"Fichier correct : niveau {d.niveau}, {len(d.machines)} machine(s).")
    else:
        print(sortie, end="")
    return 0


def _pki(args) -> int:
    from . import pki
    try:
        if args.action == "init":
            pem, _ = pki.creer_autorite(args.dossier)
            print(f"Autorité créée : {pem} (garder autorite.key hors ligne après l'émission des certificats).")
        elif args.action == "console":
            pem, key = pki.emettre_console(args.dossier)
            print(f"Certificat de la console : {pem}, {key}")
        else:
            if not args.client:
                print("Indiquer la clé du client : keryx pki portail DOSSIER ACME", file=sys.stderr)
                return 2
            pem, key = pki.emettre_portail(args.dossier, args.client)
            print(f"Certificat du portail {args.client.upper()} ({pki.nom_portail(args.client)}) : {pem}, {key}")
    except FileExistsError as exc:
        print(f"Fichier déjà présent, rien n'est écrasé : {exc.filename}", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


def _worker_etat(settings: Settings) -> int:
    """État des tâches de fond, lu dans la base. Code 1 si une tâche active est en retard : sonde du conteneur."""
    from . import taches
    try:
        executeur = taches.Executeur(None, settings, taches.registre(settings), role="cli")
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    db = _session(settings)
    try:
        etat = taches.etat(db, settings, executeur)
    finally:
        db.close()
    print(f"Tâches de fond : mode {etat['mode']}")
    for t in etat["liste"]:
        if not t["active"]:
            continue
        situation = ("en cours dans " + t["detenteur"] if t["en_cours"] else "en retard" if t["en_retard"]
                     else "en échec (" + (t["derniere_erreur"] or "?") + ")" if t["en_echec"] else "à jour")
        print(f"  {t['nom']} : {situation} ; dernier passage {t['dernier_debut_at'] or 'jamais'}, "
              f"toutes les {t['intervalle_s']} s")
    return 1 if etat["en_retard"] else 0


def _worker(settings: Settings, seulement: list[str] | None = None, une_fois: bool = False, forcer: bool = False) -> int:
    """Processus des tâches de fond (ADR-0043). Construit l'application sans la servir (le rejeu des saisies d'un
    portail appelle les fonctions des routes), démarre les tâches du registre, puis attend SIGTERM ou SIGINT : plus
    aucun passage ne commence, les passages en cours se terminent dans un délai borné et rendent leur bail. Ne migre
    jamais la base : il attend que le schéma soit à jour."""
    import logging
    import signal
    import threading
    import time

    from sqlalchemy import inspect

    from .api import create_app
    from .config import mode_taches
    try:
        mode = mode_taches(settings)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if mode != "worker" and not seulement:
        print(f"Les tâches de fond sont réglées sur « {mode} » : KERYX_TACHES=worker pour les confier à cette commande "
              "(sinon l'API les exécute déjà). Une tâche précise se lance avec --seulement.", file=sys.stderr)
        return 2
    logging.basicConfig(level=os.environ.get("KERYX_LOG_LEVEL", "INFO").upper(),
                        format="%(asctime)s %(levelname)s %(name)s : %(message)s")
    arret = threading.Event()
    anciens = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            anciens[sig] = signal.signal(sig, lambda _n, _f: arret.set())
        except ValueError:          # hors du fil principal (essais) : pas de signal, l'appelant arrête lui-même
            pass
    try:
        try:
            app = create_app(settings)
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        executeur = app.state.taches
        executeur.nommer("worker")
        if seulement:
            try:
                executeur.restreindre(seulement, forcer=forcer)
            except ValueError as exc:
                print(f"{exc}. Tâches connues : {', '.join(executeur.taches)}.", file=sys.stderr)
                return 2
        # Les migrations sont faites par le service de l'API (alembic upgrade head) : le worker attend leur fin.
        attente = time.monotonic() + 120
        while not inspect(app.state.engine).has_table("taches_fond"):
            if une_fois or arret.is_set() or time.monotonic() >= attente:
                print("Schéma de la base pas à jour (table taches_fond absente) : lancer « alembic upgrade head ».",
                      file=sys.stderr)
                return 2
            arret.wait(2)
        if une_fois:
            bilan = executeur.une_fois()
            for nom, etat in bilan.items():
                print(f"{nom} : {etat}")
            return 1 if "erreur" in bilan.values() else 0
        from . import instances
        presence = instances.Presence(app.state.SessionLocal, settings, "worker")
        try:
            presence.demarrer()
        except instances.CleDifferente as exc:
            print(str(exc), file=sys.stderr)
            return 2
        executeur.demarrer()
        print(f"Worker prêt ({executeur.instance}) : " + (", ".join(t.nom for t in executeur.actives()) or "aucune tâche"),
              flush=True)
        while not arret.wait(1):
            pass
        restantes = executeur.arreter()
        if app.state.export_audit is not None:
            app.state.export_audit.arreter()
        presence.arreter()
        print("Worker arrêté" + (f" ; encore en cours, bail laissé à son échéance : {', '.join(restantes)}"
                                 if restantes else " : passages terminés, baux rendus") + ".", flush=True)
        return 0
    finally:
        for sig, ancien in anciens.items():
            signal.signal(sig, ancien)


def _roles_base(settings: Settings, etat_seul: bool) -> int:
    """Rôles PostgreSQL séparés (ADR-0045). Sans KERYX_DATABASE_URL_MIGRATIONS, ou sous SQLite : rien à faire, un seul
    rôle sert les migrations et l'application (code 0, pour que le démarrage du conteneur continue)."""
    from sqlalchemy.exc import SQLAlchemyError

    from . import rls, roles_pg
    if not settings.database_url.startswith("postgresql"):
        print("Rôles séparés : sans objet, la base n'est pas PostgreSQL.")
        return 0
    if not settings.database_url_migrations:
        print("Rôles séparés : KERYX_DATABASE_URL_MIGRATIONS absent, un seul rôle sert les migrations et "
              "l'application (docs/exploitation.md, « Rôles PostgreSQL »).")
        # Un seul rôle : la Row-Level Security ne le borne que s'il n'est ni superutilisateur ni BYPASSRLS.
        try:
            engine = make_engine(settings.database_url)
            try:
                with engine.connect() as c:
                    attributs = roles_pg.contournement(c)
            finally:
                engine.dispose()
        except SQLAlchemyError as exc:
            print(f"Base injoignable ({type(exc).__name__}).", file=sys.stderr)
            return 2 if etat_seul else 0
        if attributs:
            print(f"DÉFAUT : {roles_pg.message_contournement(attributs)}.", file=sys.stderr)
        return 1 if (attributs and etat_seul) else 0
    try:
        if etat_seul:
            role, cree = roles_pg.nom_du_role(settings.database_url), False
            defauts = roles_pg.etat(settings.database_url_migrations, settings.database_url)
        else:
            bilan = roles_pg.preparer(settings.database_url_migrations, settings.database_url)
            role, cree, defauts = bilan["role"], bilan["cree"], bilan["defauts"]
        engine = make_engine(settings.database_url_migrations)
        try:
            with engine.connect() as c:
                migree = c.dialect.has_table(c, "tickets")
                sans_rls = rls.defauts(c) if migree else []
                journaux = rls.journaux_sans_declencheur(c) if migree else []
        finally:
            engine.dispose()
    except (roles_pg.RolesError, SQLAlchemyError) as exc:
        print(str(exc) if isinstance(exc, roles_pg.RolesError) else f"Base injoignable ({type(exc).__name__}).",
              file=sys.stderr)
        return 2
    if not etat_seul:
        print(f"Rôle applicatif {role} : {'créé' if cree else 'mis à jour'}, droits accordés.")
    for d in defauts:
        print(f"DÉFAUT : {d}.", file=sys.stderr)
    if sans_rls and etat_seul:
        print("DÉFAUT : Row-Level Security absente ou incomplète sur " + ", ".join(sans_rls)
              + " (lancer « alembic upgrade head »).", file=sys.stderr)
    elif sans_rls:
        # Mise à jour : la commande passe avant les migrations (service « migrations » du kit), qui posent la
        # Row-Level Security juste après. Une information, pas un défaut ; « --etat » contrôle l'état final.
        print(f"Row-Level Security : posée par les migrations qui suivent ({len(sans_rls)} tables).")
    if not defauts and not sans_rls:
        print(f"Rôle applicatif {role} : sans droit sur le schéma, sans BYPASSRLS"
              + (" ; Row-Level Security active et forcée sur les tables à client." if migree
                 else " ; schéma pas encore migré."))
    if journaux and etat_seul:      # sans --etat : posé par les migrations qui suivent, comme la Row-Level Security
        print("DÉFAUT : déclencheur d'ajout seul du journal d'audit absent ou désactivé sur " + ", ".join(journaux)
              + " (lancer « alembic upgrade head »).", file=sys.stderr)
    return 1 if (defauts or (etat_seul and (sans_rls or journaux))) else 0


def _portail_serve() -> int:  # pragma: no cover - lancement des serveurs
    """Portail : l'interface du client (HTTP derrière le mandataire et son pare-feu applicatif) et l'interface de
    synchronisation (TLS mutuel, seule la console s'y connecte), dans le même processus."""
    import asyncio

    import uvicorn

    from . import pki
    from .api import create_app
    from .synchro_portail import create_sync_app
    st = Settings()
    if st.mode != "portail" or not (st.sync_ca and st.sync_cert and st.sync_key):
        print("KERYX_MODE=portail et les certificats KERYX_SYNC_CA, KERYX_SYNC_CERT, KERYX_SYNC_KEY sont requis.",
              file=sys.stderr)
        return 2
    web = create_app(st)
    sync = create_sync_app(web.state.settings, SessionLocal=web.state.SessionLocal)
    c1 = uvicorn.Config(web, host=os.environ.get("KERYX_HOST", "0.0.0.0"), port=int(os.environ.get("KERYX_PORT", "8000")),
                        proxy_headers=True, log_level="info")
    c2 = uvicorn.Config(sync, host=st.sync_host, port=st.sync_port, log_level="info")
    c2.load()
    c2.ssl = pki.contexte_portail(st.sync_ca, st.sync_cert, st.sync_key)

    async def run():
        await asyncio.gather(uvicorn.Server(c1).serve(), uvicorn.Server(c2).serve())

    asyncio.run(run())
    return 0



if __name__ == "__main__":
    raise SystemExit(main())
