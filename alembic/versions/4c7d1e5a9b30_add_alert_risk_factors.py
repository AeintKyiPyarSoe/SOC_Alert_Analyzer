"""Add alerts.risk_factors (stored risk score breakdown)

Revision ID: 4c7d1e5a9b30
Revises: 31a8e8b2f901
Create Date: 2026-12-25 00:00:00.000000

"""
from collections.abc import Sequence
from typing import Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '4c7d1e5a9b30'
down_revision: Union[str, Sequence[str], None] = '31a8e8b2f901'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_column() -> bool:
    columns = sa.inspect(op.get_bind()).get_columns('alerts')
    return any(c['name'] == 'risk_factors' for c in columns)


def upgrade() -> None:
    """Upgrade schema. The application may already have added the column at startup."""
    if not _has_column():
        with op.batch_alter_table('alerts', schema=None) as batch_op:
            batch_op.add_column(sa.Column('risk_factors', sa.JSON(), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    if _has_column():
        with op.batch_alter_table('alerts', schema=None) as batch_op:
            batch_op.drop_column('risk_factors')
