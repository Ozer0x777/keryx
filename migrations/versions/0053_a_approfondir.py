"""tickets à approfondir (ADR-0055)

- `tickets.approfondir_at`, `approfondir_par`, `approfondir_note` : examen plus poussé demandé, par qui, et la note interne.

Revision ID: 0053
Revises: 0052
Create Date: 2026-12-31 19:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0053'
down_revision: Union[str, Sequence[str], None] = '0052'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('tickets') as batch:
        batch.add_column(sa.Column('approfondir_at', sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column('approfondir_par', sa.String(64), nullable=True))
        batch.add_column(sa.Column('approfondir_note', sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('tickets') as batch:
        for nom in ('approfondir_note', 'approfondir_par', 'approfondir_at'):
            batch.drop_column(nom)
