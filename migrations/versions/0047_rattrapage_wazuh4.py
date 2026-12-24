"""rattrapage des alertes de Wazuh 4.x dans l'indexeur du client (ADR-0049)

- raw_alerts, alertes_ecartees : `origine`, le manager qui a écrit une alerte 4.x. Avec l'identifiant de l'alerte,
  c'est la clé de dédoublonnage : l'identifiant seul n'est unique que chez un manager. Vide pour les lignes
  existantes, qui se comparent sur l'identifiant seul, comme avant.
- tenants : rattrapage (actif par défaut, date de début, curseur, reprise, dernière lecture, dernier échec, nombre
  d'alertes rattrapées par heure et au total). Le curseur est vide : il est posé au premier passage qui suit la
  mise à jour, et rien d'antérieur n'est relu.

Aucune table nouvelle : les politiques de Row-Level Security de la migration 0044 ne changent pas.

Revision ID: 0047
Revises: 0046
Create Date: 2026-12-24 08:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0047'
down_revision: Union[str, Sequence[str], None] = '0046'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    for table in ('raw_alerts', 'alertes_ecartees'):
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.add_column(sa.Column('origine', sa.String(length=255), nullable=True))
    with op.batch_alter_table('tenants', schema=None) as batch_op:
        batch_op.add_column(sa.Column('rattrapage_actif', sa.Boolean(), server_default=sa.true(), nullable=False))
        batch_op.add_column(sa.Column('rattrapage_depuis', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('rattrapage_curseur', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('rattrapage_reprise', sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column('rattrapage_lu_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('rattrapage_erreur', sa.String(length=300), nullable=True))
        batch_op.add_column(sa.Column('rattrapage_compteurs', sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column('rattrapage_total', sa.Integer(), server_default='0', nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('tenants', schema=None) as batch_op:
        for colonne in ('rattrapage_total', 'rattrapage_compteurs', 'rattrapage_erreur', 'rattrapage_lu_at',
                        'rattrapage_reprise', 'rattrapage_curseur', 'rattrapage_depuis', 'rattrapage_actif'):
            batch_op.drop_column(colonne)
    for table in ('alertes_ecartees', 'raw_alerts'):
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.drop_column('origine')
