"""export du journal d'audit à curseur (ADR-0007, complément du 23/12/2026) : table audit_export, un curseur par
journal exporté, placé sur la dernière entrée présente pour ne pas renvoyer tout l'historique à la mise à jour

Revision ID: 0041
Revises: 0040
Create Date: 2026-12-23 08:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0041'
down_revision: Union[str, Sequence[str], None] = '0040'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'audit_export',
        sa.Column('cible', sa.String(length=80), nullable=False),
        sa.Column('seq_exporte', sa.Integer(), server_default='0', nullable=False),
        sa.Column('exporte_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('echecs', sa.Integer(), server_default='0', nullable=False),
        sa.Column('derniere_erreur', sa.String(length=300), nullable=True),
        sa.Column('derniere_erreur_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('cible'),
    )
    # Curseurs initiaux sur la tête de chaque journal : l'export reprend aux entrées écrites après la mise à jour.
    # Avant, l'envoi se faisait au fil de l'eau, sans trace de ce qui était parti : tout renvoyer saturerait le
    # récepteur sans rien prouver de plus.
    export = sa.table('audit_export', sa.column('cible', sa.String), sa.column('seq_exporte', sa.Integer))
    bind = op.get_bind()
    lignes = []
    tete = bind.execute(sa.text("SELECT max(seq) FROM audit_log")).scalar()
    if tete:
        lignes.append({"cible": "console", "seq_exporte": tete})
    for tenant_id, generation, seq in bind.execute(sa.text(
            "SELECT tenant_id, generation, max(seq) FROM audit_portails GROUP BY tenant_id, generation")):
        lignes.append({"cible": f"portail:{tenant_id}:{generation}", "seq_exporte": seq})
    if lignes:
        op.bulk_insert(export, lignes)


def downgrade() -> None:
    op.drop_table('audit_export')
