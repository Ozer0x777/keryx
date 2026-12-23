"""journal d'audit en ajout seul et curseur confirmé de l'export syslog (revue de la 0.19.0, constats M3 et M4)

- audit_export.seq_confirme : dernier numéro tenu pour reçu par le récepteur syslog ; l'export repart de là après une
  coupure ou un redémarrage. Les curseurs existants sont tenus pour confirmés : rien n'est renvoyé à la mise à jour.
- PostgreSQL : un déclencheur refuse UPDATE, DELETE et TRUNCATE sur audit_log, UPDATE et TRUNCATE sur audit_portails,
  quel que soit le rôle (complément du 23/12/2026 de l'ADR-0045). Les droits correspondants du rôle applicatif sont
  retirés par keryx/roles_pg.py, relancé après chaque migration. Le texte est figé ici ; keryx/rls.py le recalcule
  et tests/test_revue6_journal.py compare. Sans effet sous SQLite.

Revision ID: 0045
Revises: 0044
Create Date: 2026-12-23 19:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0045'
down_revision: Union[str, Sequence[str], None] = '0044'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

AJOUT_SEUL = 'keryx_journal_ajout_seul'
JOURNAUX = {'audit_log': 'UPDATE OR DELETE OR TRUNCATE', 'audit_portails': 'UPDATE OR TRUNCATE'}


def upgrade() -> None:
    op.add_column('audit_export', sa.Column('seq_confirme', sa.Integer(), server_default='0', nullable=False))
    op.execute("UPDATE audit_export SET seq_confirme = seq_exporte")
    bind = op.get_bind()
    if bind.dialect.name != 'postgresql':
        return
    # exec_driver_sql : le corps de la fonction part tel quel, sans lecture de paramètres.
    bind.exec_driver_sql(
        f"CREATE OR REPLACE FUNCTION {AJOUT_SEUL}() RETURNS trigger LANGUAGE plpgsql AS $keryx$ BEGIN "
        "RAISE EXCEPTION USING MESSAGE = 'journal d''audit en ajout seul : ' || TG_OP || ' refusé sur ' "
        "|| TG_TABLE_NAME, ERRCODE = 'insufficient_privilege'; END $keryx$")
    for table, operations in sorted(JOURNAUX.items()):
        bind.exec_driver_sql(f"DROP TRIGGER IF EXISTS {AJOUT_SEUL} ON {table}")
        bind.exec_driver_sql(f"CREATE TRIGGER {AJOUT_SEUL} BEFORE {operations} ON {table} "
                             f"FOR EACH STATEMENT EXECUTE FUNCTION {AJOUT_SEUL}()")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        for table in sorted(JOURNAUX):
            bind.exec_driver_sql(f"DROP TRIGGER IF EXISTS {AJOUT_SEUL} ON {table}")
        bind.exec_driver_sql(f"DROP FUNCTION IF EXISTS {AJOUT_SEUL}()")
    with op.batch_alter_table('audit_export', schema=None) as batch_op:
        batch_op.drop_column('seq_confirme')
