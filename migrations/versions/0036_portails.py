"""portails séparés des clients : déclaration et suivi dans la console, file d'envoi, versions par objet ; côté
portail, objets reçus et saisies du client ; journal d'audit des portails rapatrié ; disponibilité ; génération
d'activation des comptes clients ; notification retenue jusqu'à l'accusé du portail (ADR-0027, ADR-0037)

Revision ID: 0036
Revises: 0035
Create Date: 2026-11-29 12:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0036'
down_revision: Union[str, Sequence[str], None] = '0035'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'portails',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('url', sa.String(length=300), nullable=False),
        sa.Column('adresse', sa.String(length=300), nullable=False),
        sa.Column('actif', sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column('cle_audit', sa.Text(), nullable=True),
        sa.Column('file_curseur', sa.BigInteger(), server_default='0', nullable=False),
        sa.Column('reconcilie_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('dernier_succes_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('dernier_echec_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('derniere_erreur', sa.String(length=300), nullable=True),
        sa.Column('audit_rompu_seq', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id'),
    )
    op.create_table(
        'sync_file',
        sa.Column('id', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), autoincrement=True, nullable=False),
        sa.Column('kind', sa.String(length=16), nullable=False),
        sa.Column('objet_id', sa.String(length=36), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_table(
        'sync_versions',
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('type', sa.String(length=16), nullable=False),
        sa.Column('objet_id', sa.String(length=36), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('empreinte', sa.String(length=64), nullable=True),
        sa.Column('contenu', sa.String(length=64), nullable=True),
        sa.Column('ticket_id', sa.String(length=36), nullable=True),
        sa.Column('supprime', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('tenant_id', 'type', 'objet_id'),
    )
    op.create_index('ix_sync_versions_ticket_id', 'sync_versions', ['ticket_id'], unique=False)
    op.create_table(
        'sync_recus',
        sa.Column('type', sa.String(length=16), nullable=False),
        sa.Column('objet_id', sa.String(length=36), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('ticket_id', sa.String(length=36), nullable=True),
        sa.PrimaryKeyConstraint('type', 'objet_id'),
    )
    op.create_table(
        'saisies',
        sa.Column('seq', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), autoincrement=True, nullable=False),
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('op', sa.String(length=16), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('username', sa.String(length=120), nullable=False),
        sa.Column('ticket_id', sa.String(length=36), nullable=False),
        sa.Column('params', sa.JSON(), nullable=False),
        sa.Column('objets', sa.JSON(), nullable=False),
        sa.Column('piece_id', sa.String(length=36), nullable=True),
        sa.Column('etat', sa.String(length=16), nullable=False),
        sa.Column('motif', sa.String(length=300), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('traitee_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('seq'),
        sa.UniqueConstraint('id'),
    )
    op.create_index('ix_saisies_ticket_id', 'saisies', ['ticket_id'], unique=False)
    op.create_index('ix_saisies_etat', 'saisies', ['etat'], unique=False)
    op.create_table(
        'audit_portails',
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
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
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('tenant_id', 'seq'),
    )
    op.create_table(
        'portail_mesures',
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('heure', sa.DateTime(timezone=True), nullable=False),
        sa.Column('essais', sa.Integer(), nullable=False),
        sa.Column('reussites', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('tenant_id', 'heure'),
    )
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.add_column(sa.Column('activation_gen', sa.Integer(), server_default='0', nullable=False))
    with op.batch_alter_table('notifications', schema=None) as batch_op:
        batch_op.add_column(sa.Column('portail', sa.String(length=16), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('notifications', schema=None) as batch_op:
        batch_op.drop_column('portail')
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.drop_column('activation_gen')
    op.drop_table('portail_mesures')
    op.drop_table('audit_portails')
    op.drop_index('ix_saisies_etat', table_name='saisies')
    op.drop_index('ix_saisies_ticket_id', table_name='saisies')
    op.drop_table('saisies')
    op.drop_table('sync_recus')
    op.drop_index('ix_sync_versions_ticket_id', table_name='sync_versions')
    op.drop_table('sync_versions')
    op.drop_table('sync_file')
    op.drop_table('portails')
