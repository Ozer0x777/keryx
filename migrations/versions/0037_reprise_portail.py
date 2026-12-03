"""portails séparés : numéro d'installation du portail, pour le réinitialiser après une réinstallation sans mêler
les journaux d'audit des installations successives (ADR-0037, reprise d'un portail)

Revision ID: 0037
Revises: 0036
Create Date: 2026-12-01 18:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0037'
down_revision: Union[str, Sequence[str], None] = '0036'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


COLONNES = "tenant_id, seq, ts, actor, action, object_type, object_id, entree_tenant_id, details, prev_hash, hash, verifie"


def _table(nom: str, cle: list[str], generation: bool, pk: str) -> None:
    colonnes = [sa.Column('tenant_id', sa.String(length=36), nullable=False)]
    if generation:
        colonnes.append(sa.Column('generation', sa.Integer(), server_default='1', autoincrement=False, nullable=False))
    colonnes += [
        sa.Column('seq', sa.Integer(), autoincrement=False, nullable=False),
        sa.Column('ts', sa.String(length=32), nullable=False),
        sa.Column('actor', sa.String(length=120), nullable=False),
        sa.Column('action', sa.String(length=64), nullable=False),
        sa.Column('object_type', sa.String(length=32), nullable=True),
        sa.Column('object_id', sa.String(length=64), nullable=True),
        sa.Column('entree_tenant_id', sa.String(length=36), nullable=True),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.Column('prev_hash', sa.String(length=64), nullable=False),
        sa.Column('hash', sa.String(length=64), nullable=False),
        sa.Column('verifie', sa.Boolean(), server_default=sa.false(), nullable=False),
    ]
    op.create_table(nom, *colonnes, sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
                    sa.PrimaryKeyConstraint(*cle, name=pk))


def _remplacer(cle: list[str], generation: bool, pk: str, filtre: str = "") -> None:
    """La clé primaire change : nouvelle table, copie des lignes, puis elle prend le nom de l'ancienne. Le nom de la
    contrainte suit le sens de la migration (PostgreSQL le garde après le renommage de la table)."""
    _table('audit_portails_n', cle, generation, pk)
    op.execute(f"INSERT INTO audit_portails_n ({COLONNES}) SELECT {COLONNES} FROM audit_portails {filtre}")
    op.drop_table('audit_portails')
    op.rename_table('audit_portails_n', 'audit_portails')


def upgrade() -> None:
    with op.batch_alter_table('portails') as b:
        b.add_column(sa.Column('generation', sa.Integer(), server_default='1', nullable=False))
    _remplacer(['tenant_id', 'generation', 'seq'], generation=True, pk='pk_audit_portails_generation')


def downgrade() -> None:
    # Retour en 0036 : seul le journal de la première installation de chaque portail est gardé ; ceux des
    # installations suivantes (portail réinitialisé) sont supprimés. Sauvegarder la base avant.
    _remplacer(['tenant_id', 'seq'], generation=False, pk='pk_audit_portails_seq', filtre="WHERE generation = 1")
    with op.batch_alter_table('portails') as b:
        b.drop_column('generation')
