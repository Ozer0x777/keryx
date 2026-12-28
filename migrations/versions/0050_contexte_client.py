"""contexte d'un client en Markdown, versionné (ADR-0053)

- table `contextes_client` : une ligne par version ; politique de Row-Level Security par client, comme la migration 0044
  (l'Admin n'y a pas accès).

Revision ID: 0050
Revises: 0049
Create Date: 2026-12-28 11:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0050'
down_revision: Union[str, Sequence[str], None] = '0049'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

G = "current_setting('keryx.portee', true)"
C = "string_to_array(current_setting('keryx.clients', true), ',')"
PREDICAT = f"{G} = 'systeme' OR ({G} = 'clients' AND tenant_id = ANY ({C}))"


def upgrade() -> None:
    op.create_table(
        'contextes_client',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('markdown', sa.Text(), nullable=False),
        sa.Column('auteur', sa.String(length=120), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'version'),
    )
    op.create_index('ix_contextes_client_tenant_id', 'contextes_client', ['tenant_id'])
    if op.get_bind().dialect.name != 'postgresql':
        return
    op.execute("ALTER TABLE contextes_client ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE contextes_client FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY keryx_portee ON contextes_client USING ({PREDICAT}) WITH CHECK ({PREDICAT})")


def downgrade() -> None:
    op.drop_index('ix_contextes_client_tenant_id', table_name='contextes_client')
    op.drop_table('contextes_client')
