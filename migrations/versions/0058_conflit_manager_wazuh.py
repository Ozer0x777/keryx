"""même manager Wazuh saisi sous deux adresses pour deux clients (ADR-0056)

- `tenants.wazuh_api_conflit` : autre client du même manager, tant que les deux adresses diffèrent ;
- `tenants.wazuh_api_preuves` : empreintes des agents vus sur ce manager au moment du constat.

Revision ID: 0058
Revises: 0057
Create Date: 2027-01-02 10:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '0058'
down_revision: Union[str, Sequence[str], None] = '0057'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('tenants', sa.Column('wazuh_api_conflit', sa.String(length=36), nullable=True))
    op.add_column('tenants', sa.Column('wazuh_api_preuves', sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('tenants') as lot:
        lot.drop_column('wazuh_api_preuves')
        lot.drop_column('wazuh_api_conflit')
