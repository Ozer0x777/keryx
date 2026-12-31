"""débit d'ingestion par client (ADR-0048, lot 7)

- `tenants.ingestion_limite` : alertes par minute admises pour ce client, vide : valeur de l'instance ;
- `tenants.limitation_depuis`, `limitation_at`, `limitation_annoncee_at` : limitation en cours, dernier refus, dernière annonce.

Revision ID: 0052
Revises: 0051
Create Date: 2026-12-31 16:30:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0052'
down_revision: Union[str, Sequence[str], None] = '0051'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

DATES = ('limitation_depuis', 'limitation_at', 'limitation_annoncee_at')


def upgrade() -> None:
    with op.batch_alter_table('tenants') as batch:
        batch.add_column(sa.Column('ingestion_limite', sa.Integer(), nullable=True))
        for nom in DATES:
            batch.add_column(sa.Column(nom, sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('tenants') as batch:
        for nom in (*DATES, 'ingestion_limite'):
            batch.drop_column(nom)
