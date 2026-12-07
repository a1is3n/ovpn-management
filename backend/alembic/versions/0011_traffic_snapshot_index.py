"""0011 - traffic_snapshots recorded_at index for query performance

Revision ID: 0011
Revises: 0010
Create Date: 2026-06-06
"""
from alembic import op

revision = '0011'
down_revision = '0010'
branch_labels = None
depends_on = None


def upgrade():
    op.create_index('ix_traffic_snapshots_recorded_at', 'traffic_snapshots', ['recorded_at'])


def downgrade():
    op.drop_index('ix_traffic_snapshots_recorded_at', table_name='traffic_snapshots')
