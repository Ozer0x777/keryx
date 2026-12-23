"""boîte d'envoi des notifications (date de prise, index du statut) et rejeu idempotent des saisies des portails
(table saisies_rejouees) : ADR-0041, version 0.17.0

Revision ID: 0040
Revises: 0039
Create Date: 2026-12-23 08:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0040'
down_revision: Union[str, Sequence[str], None] = '0039'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('notifications', schema=None) as batch_op:
        batch_op.add_column(sa.Column('pris_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index(batch_op.f('ix_notifications_status'), ['status'], unique=False)
    op.create_table(
        'saisies_rejouees',
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('saisie_id', sa.String(length=36), nullable=False),
        sa.Column('etat', sa.String(length=16), nullable=False),
        sa.Column('motif', sa.String(length=300), nullable=True),
        sa.Column('objet_id', sa.String(length=36), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('tenant_id', 'saisie_id'),
    )


def downgrade() -> None:
    # Retour en 0039 : une notification « en_cours » n'y serait jamais reprise ; elle repasse « en_attente ».
    op.execute("UPDATE notifications SET status = 'en_attente' WHERE status = 'en_cours'")
    op.drop_table('saisies_rejouees')
    with op.batch_alter_table('notifications', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_notifications_status'))
        batch_op.drop_column('pris_at')
