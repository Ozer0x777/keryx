"""recherche d'une valeur dans Wazuh depuis la palette Ctrl+K (ADR-0052)

- tenants : `wazuh_recherche_url`, modèle d'URL d'une recherche dans le tableau de bord ; vide, la palette ne propose rien.

Aucune table nouvelle : les politiques de Row-Level Security de la migration 0044 ne changent pas.

Revision ID: 0049
Revises: 0048
Create Date: 2026-12-28 10:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0049'
down_revision: Union[str, Sequence[str], None] = '0048'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('tenants', schema=None) as batch_op:
        batch_op.add_column(sa.Column('wazuh_recherche_url', sa.String(length=500), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('tenants', schema=None) as batch_op:
        batch_op.drop_column('wazuh_recherche_url')
