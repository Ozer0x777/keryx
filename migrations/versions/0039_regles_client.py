"""catalogue des règles de détection par client (ADR-0040) : table regles_client remplie à partir des tickets
existants, index des tickets par règle et par date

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


def downgrade() -> None:
    with op.batch_alter_table('tickets', schema=None) as batch_op:
        batch_op.drop_index('ix_ticket_regle_periode')
    with op.batch_alter_table('regles_client', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_regles_client_tenant_id'))
    op.drop_table('regles_client')
