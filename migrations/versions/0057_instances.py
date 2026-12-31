"""registre des processus en marche (ADR-0048, section 27)

- table `instances` : machine, rôle, dernier signe de vie, empreintes de ce qui doit être identique partout.

Revision ID: 0057
Revises: 0056
Create Date: 2027-01-01 00:30:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0057'
down_revision: Union[str, Sequence[str], None] = '0056'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'instances',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('machine', sa.String(length=80), nullable=False),
        sa.Column('role', sa.String(length=16), nullable=False),
        sa.Column('processus', sa.Integer(), nullable=False),
        sa.Column('empreintes', sa.JSON(), nullable=False),
        sa.Column('demarree_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('vue_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_instances_vue_at', 'instances', ['vue_at'])


def downgrade() -> None:
    op.drop_table('instances')
