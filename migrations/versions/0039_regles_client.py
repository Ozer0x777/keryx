"""catalogue et réglage des règles de détection par client (ADR-0040) : table regles_client remplie à partir des
tickets existants, index des tickets par règle et par date ; réglages, leurs preuves et leur historique

Revision ID: 0039
Revises: 0038
Create Date: 2026-12-21 14:00:00
"""
import logging
from typing import Sequence, Union
from uuid import uuid4

from alembic import op
import sqlalchemy as sa

revision: str = '0039'
down_revision: Union[str, Sequence[str], None] = '0038'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

log = logging.getLogger("alembic.runtime.migration")


def upgrade() -> None:
    op.create_table(
        'regles_client',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('rule_id', sa.String(length=32), nullable=False),
        sa.Column('description', sa.String(length=500), nullable=False),
        sa.Column('niveau', sa.Integer(), nullable=False),
        sa.Column('groupes', sa.JSON(), nullable=False),
        sa.Column('source', sa.String(length=8), server_default='alerte', nullable=False),
        sa.Column('premiere_vue_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('derniere_vue_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('alertes_total', sa.Integer(), server_default='0', nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'rule_id', name='uq_regle_client'),
    )
    with op.batch_alter_table('regles_client', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_regles_client_tenant_id'), ['tenant_id'], unique=False)
    with op.batch_alter_table('tickets', schema=None) as batch_op:
        batch_op.create_index('ix_ticket_regle_periode', ['tenant_id', 'rule_id', 'created_at'], unique=False)

    # Catalogue initial : une ligne par règle et par client déjà vus dans les tickets. Description, niveau et groupes du
    # ticket le plus récent ; alertes = somme des occurrences (les alertes brutes ont pu être purgées).
    tickets = sa.table('tickets', sa.column('tenant_id', sa.String), sa.column('rule_id', sa.String),
                       sa.column('rule_description', sa.String), sa.column('rule_level', sa.Integer),
                       sa.column('rule_groups', sa.JSON), sa.column('occurrences', sa.Integer),
                       sa.column('created_at', sa.DateTime(timezone=True)), sa.column('last_seen_at', sa.DateTime(timezone=True)))
    regles = sa.table('regles_client', sa.column('id', sa.String), sa.column('tenant_id', sa.String),
                      sa.column('rule_id', sa.String), sa.column('description', sa.String), sa.column('niveau', sa.Integer),
                      sa.column('groupes', sa.JSON), sa.column('source', sa.String),
                      sa.column('premiere_vue_at', sa.DateTime(timezone=True)),
                      sa.column('derniere_vue_at', sa.DateTime(timezone=True)), sa.column('alertes_total', sa.Integer))
    bind = op.get_bind()
    vues: dict = {}
    for t in bind.execute(sa.select(tickets).order_by(tickets.c.created_at)):
        r = vues.setdefault((t.tenant_id, t.rule_id), {"id": str(uuid4()), "tenant_id": t.tenant_id, "rule_id": t.rule_id,
                                                        "source": "alerte", "premiere_vue_at": t.created_at,
                                                        "derniere_vue_at": t.last_seen_at, "alertes_total": 0})
        r.update(description=t.rule_description or "", niveau=t.rule_level or 0, groupes=t.rule_groups or [])
        r["alertes_total"] += t.occurrences or 0
        if t.last_seen_at is not None and (r["derniere_vue_at"] is None or t.last_seen_at > r["derniere_vue_at"]):
            r["derniere_vue_at"] = t.last_seen_at
    lignes = list(vues.values())
    for i in range(0, len(lignes), 500):
        bind.execute(regles.insert(), lignes[i:i + 500])
    log.info("0039 : %d règles inscrites au catalogue à partir des tickets existants", len(lignes))

    op.create_table(
        'reglages',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('seq', sa.Integer(), nullable=False),
        sa.Column('ref', sa.String(length=40), nullable=False),
        sa.Column('rule_id', sa.String(length=64), nullable=True),
        sa.Column('type', sa.String(length=16), nullable=False),
        sa.Column('application', sa.String(length=16), nullable=False),
        sa.Column('origine', sa.String(length=16), nullable=False),
        sa.Column('statut', sa.String(length=16), nullable=False),
        sa.Column('motif', sa.Text(), nullable=False),
        sa.Column('definition', sa.JSON(), nullable=False),
        sa.Column('demande_client_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('version_regles', sa.String(length=120), nullable=True),
        sa.Column('numero_wazuh', sa.Integer(), nullable=True),
        sa.Column('fin_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('cree_par', sa.String(length=64), nullable=False),
        sa.Column('propose_par', sa.String(length=64), nullable=True),
        sa.Column('propose_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('valide_par', sa.String(length=64), nullable=True),
        sa.Column('valide_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('deploye_par', sa.String(length=64), nullable=True),
        sa.Column('deploye_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('verifie_par', sa.String(length=64), nullable=True),
        sa.Column('verifie_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('clos_par', sa.String(length=64), nullable=True),
        sa.Column('clos_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('ref'),
        sa.UniqueConstraint('tenant_id', 'seq', name='uq_reglage_seq'),
        sa.UniqueConstraint('numero_wazuh', name='uq_reglage_numero_wazuh'),
    )
    with op.batch_alter_table('reglages', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_reglages_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_reglages_statut'), ['statut'], unique=False)
        batch_op.create_index('ix_reglage_regle', ['tenant_id', 'rule_id', 'statut'], unique=False)
    op.create_table(
        'reglage_preuves',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('reglage_id', sa.String(length=36), nullable=False),
        sa.Column('ticket_id', sa.String(length=36), nullable=False),
        sa.Column('ajoute_par', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['reglage_id'], ['reglages.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['ticket_id'], ['tickets.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('reglage_id', 'ticket_id', name='uq_reglage_preuve'),
    )
    with op.batch_alter_table('reglage_preuves', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_reglage_preuves_reglage_id'), ['reglage_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_reglage_preuves_ticket_id'), ['ticket_id'], unique=False)
    op.create_table(
        'reglage_events',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('reglage_id', sa.String(length=36), nullable=False),
        sa.Column('actor', sa.String(length=64), nullable=False),
        sa.Column('action', sa.String(length=40), nullable=False),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['reglage_id'], ['reglages.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('reglage_events', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_reglage_events_reglage_id'), ['reglage_id'], unique=False)
    op.create_table(
        'alertes_ecartees',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('reglage_id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('wazuh_id', sa.String(length=64), nullable=True),
        sa.Column('sha256', sa.String(length=64), nullable=False),
        sa.Column('received_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('payload', sa.Text(), nullable=False),
        sa.Column('rule_id', sa.String(length=32), nullable=False),
        sa.Column('agent_name', sa.String(length=200), nullable=True),
        sa.Column('criticite', sa.String(length=16), nullable=False),
        sa.Column('ticket_id', sa.String(length=36), nullable=True),
        sa.Column('ticket_par', sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(['reglage_id'], ['reglages.id']),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.ForeignKeyConstraint(['ticket_id'], ['tickets.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('alertes_ecartees', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_alertes_ecartees_reglage_id'), ['reglage_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_alertes_ecartees_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_alertes_ecartees_received_at'), ['received_at'], unique=False)
        batch_op.create_index('ix_ecartee_tenant_wazuh', ['tenant_id', 'wazuh_id'], unique=False)
    op.create_table(
        'envois_regles',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('verrou', sa.String(length=36), nullable=True),
        sa.Column('statut', sa.String(length=16), nullable=False),
        sa.Column('par', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('fichier', sa.String(length=40), nullable=False),
        sa.Column('sha256', sa.String(length=64), nullable=False),
        sa.Column('contenu', sa.Text(), nullable=False),
        sa.Column('precedent', sa.Text(), nullable=True),
        sa.Column('precedent_sha256', sa.String(length=64), nullable=True),
        sa.Column('reglages', sa.JSON(), nullable=False),
        sa.Column('essai', sa.JSON(), nullable=False),
        sa.Column('message', sa.Text(), nullable=True),
        sa.Column('version_wazuh', sa.String(length=32), nullable=True),
        sa.Column('recharge_par', sa.String(length=64), nullable=True),
        sa.Column('recharge_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('deployes', sa.JSON(), nullable=False),
        sa.Column('version_avant', sa.String(length=120), nullable=True),
        sa.Column('annule_par', sa.String(length=64), nullable=True),
        sa.Column('annule_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('verrou'),
    )
    with op.batch_alter_table('envois_regles', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_envois_regles_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_envois_regles_created_at'), ['created_at'], unique=False)
    with op.batch_alter_table('tenants', schema=None) as batch_op:
        batch_op.add_column(sa.Column('seuil_reglage', sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column('wazuh_manager_dedie', sa.Boolean(), server_default=sa.false(), nullable=False))
        batch_op.add_column(sa.Column('wazuh_regles_user', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('wazuh_regles_password', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('wazuh_regles_accord', sa.String(length=300), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('tenants', schema=None) as batch_op:
        batch_op.drop_column('wazuh_regles_accord')
        batch_op.drop_column('wazuh_regles_password')
        batch_op.drop_column('wazuh_regles_user')
        batch_op.drop_column('wazuh_manager_dedie')
        batch_op.drop_column('seuil_reglage')
    op.drop_table('envois_regles')
    op.drop_table('alertes_ecartees')
    op.drop_table('reglage_events')
    op.drop_table('reglage_preuves')
    op.drop_table('reglages')
    with op.batch_alter_table('tickets', schema=None) as batch_op:
        batch_op.drop_index('ix_ticket_regle_periode')
    with op.batch_alter_table('regles_client', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_regles_client_tenant_id'))
    op.drop_table('regles_client')
