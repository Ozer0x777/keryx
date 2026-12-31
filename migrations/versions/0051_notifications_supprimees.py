"""notifications de l'interface supprimées par leur destinataire (ADR-0054)

- colonne `inbox.supprimee_at` : date de la suppression, vide tant que la notification est affichée.

Revision ID: 0051
Revises: 0050
Create Date: 2026-12-30 10:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0051'
down_revision: Union[str, Sequence[str], None] = '0050'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('inbox') as batch:
        batch.add_column(sa.Column('supprimee_at', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('inbox') as batch:
        batch.drop_column('supprimee_at')
