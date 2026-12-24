"""Add correlation_key and composite indices

Revision ID: 22cb4fb86bb9
Revises: 
Create Date: 2026-10-20 02:26:07.978235

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '22cb4fb86bb9'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _create_initial_tables() -> None:
    """Schema of the first release. Only needed for an empty database."""
    op.create_table(
        'alerts',
        sa.Column('id', sa.Uuid(), primary_key=True),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False),
        sa.Column('is_valid_timestamp', sa.Boolean(), nullable=True, server_default=sa.true()),
        sa.Column('source_type', sa.String(length=32), nullable=False),
        sa.Column('telemetry_origin', sa.String(length=32), nullable=True, server_default='HISTORICAL_LOG'),
        sa.Column('event_type', sa.String(length=64), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('source_ip', sa.String(length=45), nullable=True),
        sa.Column('destination_ip', sa.String(length=45), nullable=True),
        sa.Column('source_port', sa.Integer(), nullable=True),
        sa.Column('destination_port', sa.Integer(), nullable=True),
        sa.Column('username', sa.String(length=128), nullable=True),
        sa.Column('severity', sa.String(length=16), nullable=False),
        sa.Column('risk_score', sa.Integer(), nullable=False),
        sa.Column('mitre_technique', sa.String(length=32), nullable=True),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('raw_log', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint('risk_score BETWEEN 0 AND 100', name='chk_alert_risk_score'),
    )
    for column in ('timestamp', 'severity', 'risk_score', 'mitre_technique', 'status'):
        op.create_index(f'ix_alerts_{column}', 'alerts', [column])
    op.create_index('idx_alerts_correlation', 'alerts', ['source_ip', 'destination_ip', 'event_type', 'timestamp'])

    op.create_table(
        'incidents',
        sa.Column('id', sa.Uuid(), primary_key=True),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('risk_score', sa.Integer(), nullable=False),
        sa.Column('mitre_technique', sa.String(length=32), nullable=True),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('alert_count', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint('risk_score BETWEEN 0 AND 100', name='chk_incident_risk_score'),
        sa.CheckConstraint('alert_count >= 1', name='chk_incident_alert_count'),
    )
    for column in ('risk_score', 'status'):
        op.create_index(f'ix_incidents_{column}', 'incidents', [column])

    op.create_table(
        'incident_alerts',
        sa.Column('incident_id', sa.Uuid(), sa.ForeignKey('incidents.id', ondelete='CASCADE'), primary_key=True),
        sa.Column('alert_id', sa.Uuid(), sa.ForeignKey('alerts.id', ondelete='CASCADE'), primary_key=True),
        sa.Column('linked_at', sa.DateTime(timezone=True), nullable=False),
    )


def _add_missing_indexes(table: str, indexes: dict) -> None:
    present = {i['name'] for i in sa.inspect(op.get_bind()).get_indexes(table)}
    for name, columns in indexes.items():
        if name not in present:
            op.create_index(name, table, columns)


def upgrade() -> None:
    """Upgrade schema. The application may already have created the current tables at startup."""
    if not sa.inspect(op.get_bind()).has_table('alerts'):
        _create_initial_tables()

    nullable = {c['name'] for c in sa.inspect(op.get_bind()).get_columns('alerts') if c['nullable']}
    if nullable & {'is_valid_timestamp', 'telemetry_origin'}:
        with op.batch_alter_table('alerts', schema=None) as batch_op:
            batch_op.alter_column('is_valid_timestamp',
                   existing_type=sa.BOOLEAN(),
                   nullable=False,
                   existing_server_default=sa.true())
            batch_op.alter_column('telemetry_origin',
                   existing_type=sa.VARCHAR(length=32),
                   nullable=False,
                   existing_server_default=sa.text("'HISTORICAL_LOG'"))
    _add_missing_indexes('alerts', {
        'idx_alerts_origin_timestamp': ['telemetry_origin', 'timestamp'],
        'idx_alerts_severity_timestamp': ['severity', 'timestamp'],
        'idx_alerts_status_timestamp': ['status', 'timestamp'],
        'ix_alerts_event_type': ['event_type'],
        'ix_alerts_source_ip': ['source_ip'],
        'ix_alerts_source_type': ['source_type'],
        'ix_alerts_telemetry_origin': ['telemetry_origin'],
        'ix_alerts_username': ['username'],
    })
    _add_missing_indexes('incident_alerts', {'idx_incident_alerts_alert_id': ['alert_id']})

    if 'correlation_key' not in {c['name'] for c in sa.inspect(op.get_bind()).get_columns('incidents')}:
        op.add_column('incidents', sa.Column('correlation_key', sa.String(length=128), nullable=True))
    _add_missing_indexes('incidents', {
        'idx_incidents_correlation_status': ['correlation_key', 'status'],
        'idx_incidents_risk_last_seen': ['risk_score', 'last_seen'],
        'idx_incidents_status_last_seen': ['status', 'last_seen'],
        'ix_incidents_correlation_key': ['correlation_key'],
        'ix_incidents_first_seen': ['first_seen'],
        'ix_incidents_last_seen': ['last_seen'],
        'ix_incidents_mitre_technique': ['mitre_technique'],
    })


def downgrade() -> None:
    """Downgrade schema."""
    # ### commands auto generated by Alembic - please adjust! ###
    with op.batch_alter_table('incidents', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_incidents_mitre_technique'))
        batch_op.drop_index(batch_op.f('ix_incidents_last_seen'))
        batch_op.drop_index(batch_op.f('ix_incidents_first_seen'))
        batch_op.drop_index(batch_op.f('ix_incidents_correlation_key'))
        batch_op.drop_index('idx_incidents_status_last_seen')
        batch_op.drop_index('idx_incidents_risk_last_seen')
        batch_op.drop_index('idx_incidents_correlation_status')
        batch_op.drop_column('correlation_key')

    with op.batch_alter_table('incident_alerts', schema=None) as batch_op:
        batch_op.drop_index('idx_incident_alerts_alert_id')

    with op.batch_alter_table('alerts', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_alerts_username'))
        batch_op.drop_index(batch_op.f('ix_alerts_telemetry_origin'))
        batch_op.drop_index(batch_op.f('ix_alerts_source_type'))
        batch_op.drop_index(batch_op.f('ix_alerts_source_ip'))
        batch_op.drop_index(batch_op.f('ix_alerts_event_type'))
        batch_op.drop_index('idx_alerts_status_timestamp')
        batch_op.drop_index('idx_alerts_severity_timestamp')
        batch_op.drop_index('idx_alerts_origin_timestamp')
        batch_op.alter_column('telemetry_origin',
               existing_type=sa.VARCHAR(length=32),
               nullable=True,
               existing_server_default=sa.text("'HISTORICAL_LOG'"))
        batch_op.alter_column('is_valid_timestamp',
               existing_type=sa.BOOLEAN(),
               nullable=True,
               existing_server_default=sa.text('1'))

    # ### end Alembic commands ###
