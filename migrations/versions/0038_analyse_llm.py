"""analyse assistée par un modèle de langage local : file d'analyses, évaluations des analystes, origine des commentaires
(ADR-0039)

Revision ID: 0038
Revises: 0037
Create Date: 2026-12-18 14:00:00
"""
import logging
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0038'
down_revision: Union[str, Sequence[str], None] = '0037'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('comments', schema=None) as batch_op:
        batch_op.add_column(sa.Column('source', sa.String(length=8), server_default='humain', nullable=False))
    op.create_table(
        'analyses_llm',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('ticket_id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('statut', sa.String(length=16), nullable=False),
        sa.Column('demandee_par', sa.String(length=120), nullable=False),
        sa.Column('modele', sa.String(length=120), nullable=True),
        sa.Column('version_prompt', sa.String(length=32), nullable=True),
        sa.Column('jetons_contexte', sa.Integer(), nullable=True),
        sa.Column('duree_ms', sa.Integer(), nullable=True),
        sa.Column('comment_id', sa.String(length=36), nullable=True),
        sa.Column('demande_logs', sa.JSON(), nullable=True),
        sa.Column('erreur', sa.Text(), nullable=True),
        sa.Column('prompt', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['ticket_id'], ['tickets.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.ForeignKeyConstraint(['comment_id'], ['comments.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('ticket_id', 'version', name='uq_analyse_llm_version'),
    )
    with op.batch_alter_table('analyses_llm', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_analyses_llm_ticket_id'), ['ticket_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_analyses_llm_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_analyses_llm_statut'), ['statut'], unique=False)
    op.create_table(
        'logs_analyse',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('ticket_id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('auteur_id', sa.String(length=36), nullable=False),
        sa.Column('nom', sa.String(length=200), nullable=False),
        sa.Column('contenu', sa.Text(), nullable=False),
        sa.Column('sha256', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['ticket_id'], ['tickets.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.ForeignKeyConstraint(['auteur_id'], ['users.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('logs_analyse', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_logs_analyse_ticket_id'), ['ticket_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_logs_analyse_tenant_id'), ['tenant_id'], unique=False)
    op.create_table(
        'evaluations_llm',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('analyse_id', sa.String(length=36), nullable=False),
        sa.Column('analyste_id', sa.String(length=36), nullable=False),
        sa.Column('note', sa.Integer(), nullable=False),
        sa.Column('comment_id', sa.String(length=36), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['analyse_id'], ['analyses_llm.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['analyste_id'], ['users.id']),
        sa.ForeignKeyConstraint(['comment_id'], ['comments.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('analyse_id', 'analyste_id', name='uq_evaluation_llm'),
    )
    with op.batch_alter_table('evaluations_llm', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_evaluations_llm_analyse_id'), ['analyse_id'], unique=False)


def downgrade() -> None:
    """ATTENTION : ce retour en 0037 DÉTRUIT des données. Sauvegarder la base avant (`docs/exploitation.md`).

    Sont supprimés, sans retour possible :
    - les tables `analyses_llm` (dont le texte envoyé au modèle), `logs_analyse` (logs collés par l'équipe) et
      `evaluations_llm` ;
    - les commentaires écrits par l'analyse automatique (`source = 'llm'`) et les retours d'évaluation des analystes
      (`source = 'retour'`).

    Pourquoi supprimer ces commentaires plutôt que les garder : la colonne `source` disparaît avec ce retour. S'ils
    restaient, une remontée en 0038 les marquerait « humain » (valeur par défaut) : l'analyse du modèle s'afficherait
    alors comme un commentaire d'analyste ordinaire et serait transmise au modèle à l'analyse suivante, ce que
    l'ADR-0039 (décision 7) interdit. Les autres commentaires ne sont pas touchés.

    Sont conservés : le compte de service `service-llm` (sans mot de passe utilisable, il reste auteur d'éventuelles
    lignes tierces) et les événements internes du registre des tickets (`analyse_llm*`, `logs_ajoutes`), qui ne
    portent que des références. Les nombres de lignes supprimées sont écrits au journal de la migration.
    """
    journal = logging.getLogger("alembic.runtime.migration")
    if not op.get_context().as_sql:
        bind = op.get_bind()
        comptes = {nom: bind.execute(sa.text(sql)).scalar() or 0 for nom, sql in (
            ("analyses", "SELECT count(*) FROM analyses_llm"),
            ("logs ajoutés", "SELECT count(*) FROM logs_analyse"),
            ("évaluations", "SELECT count(*) FROM evaluations_llm"),
            ("commentaires de l'analyse automatique et retours", "SELECT count(*) FROM comments WHERE source IN ('llm', 'retour')"))}
        journal.warning("Retour en 0037 : suppression définitive de %s.",
                        ", ".join(f"{n} {nom}" for nom, n in comptes.items()))
    else:
        journal.warning("Retour en 0037 : suppression définitive des analyses, des logs ajoutés, des évaluations et des "
                        "commentaires de source « llm » et « retour ».")
    with op.batch_alter_table('logs_analyse', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_logs_analyse_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_logs_analyse_ticket_id'))
    op.drop_table('logs_analyse')
    with op.batch_alter_table('evaluations_llm', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_evaluations_llm_analyse_id'))
    op.drop_table('evaluations_llm')
    with op.batch_alter_table('analyses_llm', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_analyses_llm_statut'))
        batch_op.drop_index(batch_op.f('ix_analyses_llm_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_analyses_llm_ticket_id'))
    op.drop_table('analyses_llm')
    # Avant de perdre la colonne : ces commentaires ne doivent pas redevenir « humain » à la remontée (voir plus haut).
    op.execute("DELETE FROM comments WHERE source IN ('llm', 'retour')")
    with op.batch_alter_table('comments', schema=None) as batch_op:
        batch_op.drop_column('source')
