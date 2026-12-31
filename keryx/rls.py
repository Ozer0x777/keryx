"""Row-Level Security de PostgreSQL : le cloisonnement par client appliqué par la base elle-même (ADR-0045).

Troisième barrière, sous les filtres des routes et sous le filtre de l'ORM (keryx/portee.py, ADR-0044). Elle couvre ce
que le filtre de l'ORM ne voit pas : le SQL brut (`text()`) et les tables filles sans `tenant_id` (commentaires,
événements d'un ticket, chaîne de possession, évaluations des analyses, événements et preuves d'un réglage).

Chaque transaction annonce à PostgreSQL la portée de sa session par deux réglages de transaction (`SET LOCAL`, posés
par `set_config(..., true)` : ils disparaissent à la fin de la transaction et ne suivent donc jamais la connexion
quand elle retourne au pool) :

- `keryx.portee` : `clients`, `admin` ou `systeme` ; vide ou absent : aucune portée ;
- `keryx.clients` : identifiants des clients de la portée, séparés par des virgules.

Une politique par table lit ces réglages : portée `clients`, les lignes de ces clients ; `systeme`, tout ; `admin`,
les tables que l'Admin administre (portee.ADMIN_TOUS_CLIENTS) ; aucune portée, aucune ligne. Les lignes sans client
des tables communes (portee.COMMUNES) se lisent dans toute portée déclarée, comme sous le filtre de l'ORM. Une table
fille suit sa table parente par un EXISTS.

Les politiques sont posées par la migration 0044, qui en garde le texte figé ; ce module les recalcule d'après le
modèle, pour les bases créées sans migration (tests) et pour vérifier qu'une table ajoutée au modèle n'a pas été
oubliée (tests/test_rls.py). Sans effet sous SQLite. [PDIS IV.3.8.g ; PRIS IV.3.d]
"""
from __future__ import annotations

from sqlalchemy import text

from . import portee

POLITIQUE = "keryx_portee"
POLITIQUE_JOURNAL = "keryx_journal_ajout"
# Journaux en ajout seul (complément du 23/12/2026 de l'ADR-0045) : opérations refusées par un déclencheur, quel que
# soit le rôle, et droits retirés au rôle applicatif (keryx/roles_pg.py). table -> opérations refusées.
# La copie du journal d'un portail garde la suppression : la destruction des données d'un client en fin de
# prestation (PDIS IV.5.2.f) l'emporte, et s'inscrit elle-même au journal de la console.
AJOUT_SEUL = "keryx_journal_ajout_seul"
JOURNAUX = {"audit_log": ("UPDATE", "DELETE", "TRUNCATE"), "audit_portails": ("UPDATE", "TRUNCATE")}
REGLAGE_PORTEE, REGLAGE_CLIENTS = portee.REGLAGE_PORTEE, portee.REGLAGE_CLIENTS

# Tables filles : pas de tenant_id, le client est celui de la ligne parente. table -> (table parente, colonne).
FILLES = {
    "comments": ("tickets", "ticket_id"),
    "ticket_events": ("tickets", "ticket_id"),
    "custody_events": ("attachments", "attachment_id"),
    "evaluations_llm": ("analyses_llm", "analyse_id"),
    "reglage_events": ("reglages", "reglage_id"),
    "reglage_preuves": ("reglages", "reglage_id"),
}
# Tables sans politique, avec la raison. Toute table du modèle est soit à client, soit fille, soit ici : une table
# nouvelle oblige à choisir (tests/test_rls.py).
SANS_RLS = {
    "user_tenants": "table des droits : lue pour calculer la portée, avant qu'elle soit connue (ADR-0044)",
    "tenants": "liste des clients : lue à la connexion et par l'ingestion avant toute portée ; bornée par les routes",
    "users": "comptes : lus à la connexion, avant toute portée",
    "sessions": "sessions des navigateurs : lues avant toute portée",
    "webauthn_credentials": "clés de sécurité d'un compte : lues à la connexion",
    "oidc_flows": "connexions OIDC en cours : avant toute portée",
    "rate_hits": "limites de débit : avant toute portée, aucune donnée de client",
    "instances": "processus en marche : machine, dates et empreintes de réglages, sans contenu ni client",
    "reperes_instance": "états partagés entre processus : identifiants et dates, sans contenu ; lus avant toute portée",
    "inbox": "cloche d'un compte : bornée par le compte (user_id), sans lien de clé étrangère avec un client",
    "saved_filters": "filtres enregistrés d'un compte : bornés par le compte",
    "system_settings": "réglages de l'instance",
    "mitre_mappings": "référentiel commun, sans donnée de client",
    "mitre_techniques": "référentiel commun, sans donnée de client",
    "canaux_astreinte": "canaux on-call de l'équipe, communs à l'instance",
    "taches_fond": "registre des tâches de fond",
    "taches_demandes": "demandes de passage des tâches de fond",
    "audit_export": "curseurs de l'export du journal",
    "audit_controles": "points de contrôle de l'audit log, communs à l'instance",
    "sync_file": "file d'envoi de la console : type et identifiant d'objet, sans contenu",
    "sync_recus": "portail (un seul client) : versions reçues",
    "serveurs_partages": "clés d'ingestion des serveurs partagés : lues avant toute portée, aucune donnée de client",
    "saisies": "portail (un seul client) : saisies en attente de la console",
}

_G = f"current_setting('{REGLAGE_PORTEE}', true)"
_C = f"string_to_array(current_setting('{REGLAGE_CLIENTS}', true), ',')"


def tables_a_client(metadata) -> list[str]:
    """Tables qui portent un tenant_id et reçoivent une politique : les mêmes que celles du filtre de l'ORM."""
    return sorted(t.name for t in metadata.tables.values()
                  if "tenant_id" in t.c and t.name not in portee.HORS_FILTRE)


def _hors_systeme(table: str, colonne: str) -> str:
    termes = [f"({_G} = '{portee.CLIENTS}' AND {colonne} = ANY ({_C}))"]
    if table in portee.ADMIN_TOUS_CLIENTS:
        termes.append(f"{_G} = '{portee.ADMIN}'")
    if table in portee.COMMUNES:
        termes.append(f"({colonne} IS NULL AND {_G} IN ('{portee.CLIENTS}', '{portee.ADMIN}'))")
    return " OR ".join(termes)


def predicat(table: str) -> str:
    """Condition de la politique d'une table : la ligne est-elle dans la portée annoncée par la transaction ?"""
    if table in portee.FERMEES:
        return f"{_G} = '{portee.SYSTEME}'"
    if table in FILLES:
        parente, colonne = FILLES[table]
        return (f"{_G} = '{portee.SYSTEME}' OR EXISTS (SELECT 1 FROM {parente} p WHERE p.id = {table}.{colonne} "
                f"AND ({_hors_systeme(parente, 'p.tenant_id')}))")
    return f"{_G} = '{portee.SYSTEME}' OR {_hors_systeme(table, 'tenant_id')}"


def tables_protegees(metadata) -> list[str]:
    return sorted({*tables_a_client(metadata), *FILLES, *portee.FERMEES})


def sql_activer(metadata) -> list[str]:
    """Instructions qui posent la RLS sur toutes les tables à client et leurs tables filles. Rejouables."""
    sql = []
    for table in tables_protegees(metadata):
        p = predicat(table)
        sql += [f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY",
                # FORCE : la politique vaut aussi pour le rôle propriétaire de la table (installation à un seul rôle).
                f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY",
                f"DROP POLICY IF EXISTS {POLITIQUE} ON {table}",
                f"CREATE POLICY {POLITIQUE} ON {table} USING ({p}) WITH CHECK ({p})"]
    for table in sorted(portee.ECRITURE_LIBRE):
        # Journal d'audit : chaîne unique, écrite par toute session, y compris sans portée pour tracer un refus.
        sql += [f"DROP POLICY IF EXISTS {POLITIQUE_JOURNAL} ON {table}",
                f"CREATE POLICY {POLITIQUE_JOURNAL} ON {table} FOR INSERT WITH CHECK (true)"]
    return sql


def sql_journaux() -> list[str]:
    """Instructions qui posent le déclencheur d'ajout seul sur les journaux. Rejouables. Le message est composé
    sans caractère « % » : l'instruction passe telle quelle par tous les pilotes."""
    sql = [f"CREATE OR REPLACE FUNCTION {AJOUT_SEUL}() RETURNS trigger LANGUAGE plpgsql AS $keryx$ BEGIN "
           "RAISE EXCEPTION USING MESSAGE = 'journal d''audit en ajout seul : ' || TG_OP || ' refusé sur ' "
           "|| TG_TABLE_NAME, ERRCODE = 'insufficient_privilege'; END $keryx$"]
    for table, operations in sorted(JOURNAUX.items()):
        sql += [f"DROP TRIGGER IF EXISTS {AJOUT_SEUL} ON {table}",
                f"CREATE TRIGGER {AJOUT_SEUL} BEFORE {' OR '.join(operations)} ON {table} "
                f"FOR EACH STATEMENT EXECUTE FUNCTION {AJOUT_SEUL}()"]
    return sql


def sql_retirer_journaux() -> list[str]:
    return [*(f"DROP TRIGGER IF EXISTS {AJOUT_SEUL} ON {table}" for table in sorted(JOURNAUX)),
            f"DROP FUNCTION IF EXISTS {AJOUT_SEUL}()"]


def sql_retirer(metadata) -> list[str]:
    sql = []
    for table in sorted(portee.ECRITURE_LIBRE):
        sql.append(f"DROP POLICY IF EXISTS {POLITIQUE_JOURNAL} ON {table}")
    for table in tables_protegees(metadata):
        sql += [f"DROP POLICY IF EXISTS {POLITIQUE} ON {table}",
                f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY",
                f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY"]
    return sql


def _metadata(metadata=None):
    if metadata is None:
        from . import models  # noqa: F401 - toutes les tables doivent être déclarées
        from .db import Base
        metadata = Base.metadata
    return metadata


def appliquer(connexion, metadata=None) -> int:
    """Pose la RLS d'après le modèle, sur une base créée sans migration (tests). PostgreSQL seulement ; à lancer par
    le rôle propriétaire des tables. Rend le nombre de tables protégées."""
    if connexion.dialect.name != "postgresql":
        return 0
    metadata = _metadata(metadata)
    for instruction in sql_activer(metadata):
        connexion.execute(text(instruction))
    for instruction in sql_journaux():
        connexion.exec_driver_sql(instruction)
    return len(tables_protegees(metadata))


def retirer(connexion, metadata=None) -> None:
    if connexion.dialect.name != "postgresql":
        return
    for instruction in sql_retirer_journaux():
        connexion.exec_driver_sql(instruction)
    for instruction in sql_retirer(_metadata(metadata)):
        connexion.execute(text(instruction))


def etat(connexion) -> dict[str, dict]:
    """État de la RLS de chaque table du schéma public : activée, forcée, politiques (nom, commande, conditions)."""
    tables = {nom: {"active": active, "forcee": forcee, "politiques": {}}
              for nom, active, forcee in connexion.execute(text(
                  "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c "
                  "JOIN pg_namespace n ON n.oid = c.relnamespace "
                  "WHERE n.nspname = 'public' AND c.relkind = 'r'"))}
    for table, nom, commande, qual, check in connexion.execute(text(
            "SELECT tablename, policyname, cmd, qual, with_check FROM pg_policies WHERE schemaname = 'public'")):
        tables[table]["politiques"][nom] = (commande, qual, check)
    return tables


def defauts(connexion, metadata=None) -> list[str]:
    """Tables à client ou filles du modèle dont la RLS manque, n'est pas forcée ou n'a pas sa politique."""
    releve = etat(connexion)
    manques = []
    for table in tables_protegees(_metadata(metadata)):
        e = releve.get(table)
        if e is None or not (e["active"] and e["forcee"] and POLITIQUE in e["politiques"]):
            manques.append(table)
    return manques



def journaux_sans_declencheur(connexion) -> list[str]:
    """Journaux dont le déclencheur d'ajout seul manque, est désactivé ou ne couvre pas toutes ses opérations."""
    # pg_trigger.tgtype, bits de l'événement : 8 = DELETE, 16 = UPDATE, 32 = TRUNCATE.
    bits = {"DELETE": 8, "UPDATE": 16, "TRUNCATE": 32}
    poses = dict(connexion.execute(text(
        "SELECT c.relname, t.tgtype FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
        "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND t.tgname = :nom "
        "AND t.tgenabled <> 'D' AND NOT t.tgisinternal"), {"nom": AJOUT_SEUL}).all())
    return [table for table, operations in sorted(JOURNAUX.items())
            if any(not (poses.get(table, 0) & bits[o]) for o in operations)]
