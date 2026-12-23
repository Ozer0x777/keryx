"""points de contrôle automatiques du journal d'audit (ADR-0007, complément du 23/12/2026 sur les points de contrôle
automatiques) : table audit_controles, un point par passage de la tâche de contrôle du journal

Revision ID: 0043
Revises: 0042
Create Date: 2026-12-23 10:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0043'
down_revision: Union[str, Sequence[str], None] = '0042'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'audit_controles',
        sa.Column('seq', sa.Integer(), autoincrement=False, nullable=False),
        sa.Column('sceau', sa.String(length=64), nullable=False),
        sa.Column('tete', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('origine', sa.String(length=16), server_default='auto', nullable=False),
        sa.Column('verifie_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('fichier_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('timestamp_id', sa.String(length=36), nullable=True),
        sa.ForeignKeyConstraint(['timestamp_id'], ['timestamps.id']),
        sa.PrimaryKeyConstraint('seq'),
    )


def downgrade() -> None:
    op.drop_table('audit_controles')
