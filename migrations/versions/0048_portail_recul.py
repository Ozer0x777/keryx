"""portail revenu en arrière (ADR-0048, section 16.2)

- portails : `recul_at`, date du dernier retour en arrière détecté (portail restauré d'une sauvegarde, ou redémarré
  sur une copie plus ancienne de son disque), et `recul_comptes`, les comptes remis à zéro à cette occasion.

Aucune table nouvelle : les politiques de Row-Level Security de la migration 0044 ne changent pas.

Revision ID: 0048
Revises: 0047
Create Date: 2026-12-24 13:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0048'
down_revision: Union[str, Sequence[str], None] = '0047'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('portails', schema=None) as batch_op:
        batch_op.add_column(sa.Column('recul_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('recul_comptes', sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('portails', schema=None) as batch_op:
        batch_op.drop_column('recul_comptes')
        batch_op.drop_column('recul_at')
