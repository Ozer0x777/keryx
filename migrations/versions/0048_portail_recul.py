"""portail revenu en arrière (ADR-0048, section 16.2)

- portails : `recul_at`, date du dernier retour en arrière traité (portail restauré d'une sauvegarde, ou redémarré
  sur une copie plus ancienne de son disque) ; `recul_comptes`, les comptes à réactiver ; `recul_limite`, date du
  point commun au-delà de laquelle leurs saisies sont refusées ; `recul_a_examiner`, second retour en arrière
  rapproché ; `audit_base_seq` et `audit_base_hash`, début de la copie du journal de l'installation en cours ;
  `tete_vue_seq` et `tete_vue_hash`, plus haute tête vue quand la copie est en retard.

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
        batch_op.add_column(sa.Column('recul_limite', sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column('recul_a_examiner', sa.Boolean(), server_default=sa.false(), nullable=False))
        batch_op.add_column(sa.Column('audit_base_seq', sa.Integer(), server_default='0', nullable=False))
        batch_op.add_column(sa.Column('audit_base_hash', sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column('tete_vue_seq', sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column('tete_vue_hash', sa.String(length=64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('portails', schema=None) as batch_op:
        for colonne in ('tete_vue_hash', 'tete_vue_seq', 'audit_base_hash', 'audit_base_seq', 'recul_a_examiner',
                        'recul_limite', 'recul_comptes', 'recul_at'):
            batch_op.drop_column(colonne)
