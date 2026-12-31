"""quota de pièces par client (ADR-0048, section 23)

- `tenants.pieces_max_mo` : volume des pièces gardées, en Mo ; vide : valeur de l'instance.

Revision ID: 0055
Revises: 0054
Create Date: 2026-12-31 22:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0055'
down_revision: Union[str, Sequence[str], None] = '0054'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('tenants') as batch:
        batch.add_column(sa.Column('pieces_max_mo', sa.Integer(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('tenants') as batch:
        batch.drop_column('pieces_max_mo')
