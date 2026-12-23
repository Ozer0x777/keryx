"""réception des alertes de Wazuh 5 (findings), Wazuh 4 et 5 en même temps (ADR-0047)

- Identifiants de règle à 64 caractères (un identifiant Wazuh 5 est un UUID de 36 caractères) : tickets, catalogue
  des règles, alertes écartées, table de correspondance MITRE.
- tickets : niveau d'origine en texte (`rule_niveau`) et format de l'alerte d'origine (`format_alerte`, « 4 » pour
  l'existant).
- regles_client : niveau d'origine, espace Wazuh 5 et identifiant Content Manager de la règle.
- tenants : version de Wazuh choisie par le manager d'équipe, format de la dernière alerte reçue, lecture des findings
  (activation, curseur, reprise, dernière lecture, dernier échec), importance des équipements tenue dans Keryx.

Aucune table nouvelle : les politiques de Row-Level Security de la migration 0044 ne changent pas.

Revision ID: 0046
Revises: 0045
Create Date: 2026-12-23 23:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0046'
down_revision: Union[str, Sequence[str], None] = '0045'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

REGLES = (('tickets', False), ('regles_client', False), ('alertes_ecartees', False), ('mitre_mappings', True))


def upgrade() -> None:
    for table, vide in REGLES:
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.alter_column('rule_id', existing_type=sa.String(length=32), type_=sa.String(length=64),
                                  existing_nullable=vide)
    with op.batch_alter_table('tickets', schema=None) as batch_op:
        batch_op.add_column(sa.Column('rule_niveau', sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column('format_alerte', sa.String(length=1), server_default='4', nullable=False))
    with op.batch_alter_table('regles_client', schema=None) as batch_op:
        batch_op.add_column(sa.Column('niveau_texte', sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column('espace', sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column('cm_id', sa.String(length=64), nullable=True))
    with op.batch_alter_table('tenants', schema=None) as batch_op:
        batch_op.add_column(sa.Column('wazuh_version_forcee', sa.String(length=1), nullable=True))
        batch_op.add_column(sa.Column('wazuh_format_vu', sa.String(length=1), nullable=True))
        batch_op.add_column(sa.Column('wazuh5_ingestion', sa.Boolean(), server_default=sa.false(), nullable=False))
        batch_op.add_column(sa.Column('wazuh5_curseur', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('wazuh5_reprise', sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column('wazuh5_lu_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('wazuh5_erreur', sa.String(length=300), nullable=True))
        batch_op.add_column(sa.Column('importance_equipements', sa.JSON(), nullable=True))


def downgrade() -> None:
    # Un identifiant de règle Wazuh 5 ne tient pas dans 32 caractères : le retour arrière n'est possible que sans
    # ticket ni règle Wazuh 5 (PostgreSQL refuse sinon de raccourcir la colonne ; SQLite ne contrôle pas la longueur).
    with op.batch_alter_table('tenants', schema=None) as batch_op:
        for colonne in ('importance_equipements', 'wazuh5_erreur', 'wazuh5_lu_at', 'wazuh5_reprise', 'wazuh5_curseur',
                        'wazuh5_ingestion', 'wazuh_format_vu', 'wazuh_version_forcee'):
            batch_op.drop_column(colonne)
    with op.batch_alter_table('regles_client', schema=None) as batch_op:
        for colonne in ('cm_id', 'espace', 'niveau_texte'):
            batch_op.drop_column(colonne)
    with op.batch_alter_table('tickets', schema=None) as batch_op:
        batch_op.drop_column('format_alerte')
        batch_op.drop_column('rule_niveau')
    for table, vide in REGLES:
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.alter_column('rule_id', existing_type=sa.String(length=64), type_=sa.String(length=32),
                                  existing_nullable=vide)
