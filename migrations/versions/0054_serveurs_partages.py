"""serveur Wazuh partagé entre clients (ADR-0056)

- `serveurs_partages` : clé d'ingestion d'un manager qui sert plusieurs clients, un groupe d'agents par client ;
- `wazuh_agents.premier_releve_at` : arrivée d'un agent chez un client, pour dater ses alertes ;
- `alertes_a_attribuer` : alertes dont le client n'est pas certain. Row-Level Security fermée à toute portée sauf le système.

Revision ID: 0054
Revises: 0053
Create Date: 2026-12-31 20:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0054'
down_revision: Union[str, Sequence[str], None] = '0053'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

PREDICAT = "current_setting('keryx.portee', true) = 'systeme'"


def upgrade() -> None:
    op.create_table(
        'serveurs_partages',
        sa.Column('id', sa.String(36), nullable=False),
        sa.Column('name', sa.String(120), nullable=False),
        sa.Column('api_url', sa.String(300), nullable=False),
        sa.Column('clients', sa.Text(), nullable=False),
        sa.Column('prefix', sa.String(12), nullable=False),
        sa.Column('key_hash', sa.String(64), nullable=False),
        sa.Column('revoked', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('annonce_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('key_hash'),
    )
    op.create_index('ix_serveurs_partages_api_url', 'serveurs_partages', ['api_url'])
    op.create_table(
        'alertes_a_attribuer',
        sa.Column('id', sa.String(36), nullable=False),
        sa.Column('serveur_id', sa.String(36), nullable=False),
        sa.Column('raison', sa.String(24), nullable=False),
        sa.Column('format_alerte', sa.String(1), nullable=False),
        sa.Column('agent_id', sa.String(32), nullable=False),
        sa.Column('agent_name', sa.String(200), nullable=False),
        sa.Column('rule_id', sa.String(64), nullable=False),
        sa.Column('rule_description', sa.String(500), nullable=False),
        sa.Column('criticite', sa.String(16), nullable=False),
        sa.Column('wazuh_id', sa.String(64), nullable=True),
        sa.Column('origine', sa.String(255), nullable=True),
        sa.Column('sha256', sa.String(64), nullable=False),
        sa.Column('payload', sa.Text(), nullable=False),
        sa.Column('received_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('ecartee_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('ecartee_par', sa.String(64), nullable=True),
        sa.Column('ecartee_motif', sa.String(1000), nullable=True),
        sa.ForeignKeyConstraint(['serveur_id'], ['serveurs_partages.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_a_attribuer_wazuh', 'alertes_a_attribuer', ['serveur_id', 'wazuh_id'])
    op.create_index('ix_a_attribuer_ouvertes', 'alertes_a_attribuer', ['ecartee_at', 'received_at'])
    op.add_column('wazuh_agents', sa.Column('premier_releve_at', sa.DateTime(timezone=True), nullable=True))
    if op.get_bind().dialect.name != 'postgresql':
        return
    op.execute("ALTER TABLE alertes_a_attribuer ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE alertes_a_attribuer FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY keryx_portee ON alertes_a_attribuer USING ({PREDICAT}) WITH CHECK ({PREDICAT})")


def downgrade() -> None:
    with op.batch_alter_table('wazuh_agents') as lot:
        lot.drop_column('premier_releve_at')
    op.drop_table('alertes_a_attribuer')
    op.drop_table('serveurs_partages')
