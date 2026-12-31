"""états partagés entre processus (ADR-0048, section 25)

- table `reperes_instance` : jetons de déconnexion déjà reçus, premier report d'une saisie de portail.

Revision ID: 0056
Revises: 0055
Create Date: 2026-12-31 23:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0056'
down_revision: Union[str, Sequence[str], None] = '0055'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'reperes_instance',
        sa.Column('usage', sa.String(length=32), nullable=False),
        sa.Column('cle', sa.String(length=120), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('usage', 'cle'),
    )
    op.create_index('ix_reperes_instance_created_at', 'reperes_instance', ['created_at'])


def downgrade() -> None:
    op.drop_table('reperes_instance')
