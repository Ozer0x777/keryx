"""tâches de fond et worker (ADR-0043) : table taches_fond (bail et état de chaque tâche du registre) et table
taches_demandes (actions que l'API confie au worker en mode worker)

Revision ID: 0042
Revises: 0041
Create Date: 2026-12-23 10:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0042'
down_revision: Union[str, Sequence[str], None] = '0041'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'taches_fond',
        sa.Column('nom', sa.String(length=40), nullable=False),
        sa.Column('jeton', sa.String(length=36), nullable=True),
        sa.Column('detenteur', sa.String(length=120), nullable=True),
        sa.Column('pris_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('bail_expire_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('reprises', sa.Integer(), server_default='0', nullable=False),
        sa.Column('inscrite_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('dernier_detenteur', sa.String(length=120), nullable=True),
        sa.Column('dernier_debut_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('dernier_fin_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('dernier_succes_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('duree_ms', sa.Integer(), nullable=True),
        sa.Column('executions', sa.Integer(), server_default='0', nullable=False),
        sa.Column('echecs', sa.Integer(), server_default='0', nullable=False),
        sa.Column('derniere_erreur', sa.String(length=120), nullable=True),
        sa.Column('derniere_erreur_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('nom'),
    )
    op.create_table(
        'taches_demandes',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('type', sa.String(length=40), nullable=False),
        sa.Column('params', sa.JSON(), nullable=False),
        sa.Column('statut', sa.String(length=16), nullable=False),
        sa.Column('resultat', sa.JSON(), nullable=True),
        sa.Column('demandee_par', sa.String(length=120), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_taches_demandes_statut'), 'taches_demandes', ['statut'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_taches_demandes_statut'), table_name='taches_demandes')
    op.drop_table('taches_demandes')
    op.drop_table('taches_fond')
