"""Row-Level Security de PostgreSQL (ADR-0045 ; ADR-0041, décision 4) : politique par client sur les 27 tables à
client et sur leurs 6 tables filles, activée et forcée. Sans effet sous SQLite.

La portée de la session est annoncée à chaque transaction par les réglages keryx.portee (clients, admin, systeme) et
keryx.clients (identifiants séparés par des virgules), voir keryx/portee.py. Sans portée annoncée : aucune ligne.
Le texte des politiques est figé ici ; keryx/rls.py le recalcule d'après le modèle et tests/test_rls.py compare.

Revision ID: 0044
Revises: 0043
Create Date: 2026-12-23 15:00:00
"""
from typing import Sequence, Union

from alembic import op

revision: str = '0044'
down_revision: Union[str, Sequence[str], None] = '0043'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

A_CLIENT = (
    'actions_client', 'alertes_ecartees', 'analyses_llm', 'api_keys', 'attachments', 'audit_log', 'audit_portails',
    'crisis_entries', 'envois_regles', 'hash_lookups', 'logs_analyse', 'mesures_endiguement', 'notifications',
    'observables', 'portail_mesures', 'portails', 'raw_alerts', 'reglages', 'regles_client', 'saisies_rejouees',
    'sync_versions', 'templates', 'ticket_links', 'tickets', 'timestamps', 'wazuh_agent_events', 'wazuh_agents',
)
# Tables que le rôle Admin administre pour tous les clients (ADR-0044).
ADMIN = ('api_keys', 'portails', 'sync_versions', 'audit_portails', 'audit_log')
# Tables dont les lignes sans client se lisent dans toute portée déclarée (ADR-0044).
COMMUNES = ('templates', 'timestamps', 'audit_log')
# Tables filles : table -> (table parente, colonne qui la désigne).
FILLES = {
    'comments': ('tickets', 'ticket_id'),
    'ticket_events': ('tickets', 'ticket_id'),
    'custody_events': ('attachments', 'attachment_id'),
    'evaluations_llm': ('analyses_llm', 'analyse_id'),
    'reglage_events': ('reglages', 'reglage_id'),
    'reglage_preuves': ('reglages', 'reglage_id'),
}
G = "current_setting('keryx.portee', true)"
C = "string_to_array(current_setting('keryx.clients', true), ',')"


def _hors_systeme(table: str, colonne: str) -> str:
    termes = [f"({G} = 'clients' AND {colonne} = ANY ({C}))"]
    if table in ADMIN:
        termes.append(f"{G} = 'admin'")
    if table in COMMUNES:
        termes.append(f"({colonne} IS NULL AND {G} IN ('clients', 'admin'))")
    return " OR ".join(termes)


def _predicat(table: str) -> str:
    if table in FILLES:
        parente, colonne = FILLES[table]
        return (f"{G} = 'systeme' OR EXISTS (SELECT 1 FROM {parente} p WHERE p.id = {table}.{colonne} "
                f"AND ({_hors_systeme(parente, 'p.tenant_id')}))")
    return f"{G} = 'systeme' OR {_hors_systeme(table, 'tenant_id')}"


def upgrade() -> None:
    if op.get_bind().dialect.name != 'postgresql':
        return
    for table in sorted({*A_CLIENT, *FILLES}):
        p = _predicat(table)
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        # FORCE : la politique vaut aussi pour le rôle propriétaire (installation à un seul rôle).
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY keryx_portee ON {table} USING ({p}) WITH CHECK ({p})")
    # Journal d'audit : chaîne unique, écrite par toute session, y compris sans portée pour tracer un refus.
    op.execute("CREATE POLICY keryx_journal_ajout ON audit_log FOR INSERT WITH CHECK (true)")


def downgrade() -> None:
    if op.get_bind().dialect.name != 'postgresql':
        return
    op.execute("DROP POLICY IF EXISTS keryx_journal_ajout ON audit_log")
    for table in sorted({*A_CLIENT, *FILLES}):
        op.execute(f"DROP POLICY IF EXISTS keryx_portee ON {table}")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
