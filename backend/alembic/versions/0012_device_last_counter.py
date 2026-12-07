"""Add last_rx_counter / last_tx_counter to vpn_devices

Tracks the last polled management-interface counter per device so lifetime
traffic is accumulated incrementally and durably (restart-safe, no double count),
instead of relying on the 24h-pruned traffic_snapshots.

Revision ID: 0012
Revises: 0011
Create Date: 2026-06-07
"""
from alembic import op
import sqlalchemy as sa

revision = '0012'
down_revision = '0011'
branch_labels = None
depends_on = None


def upgrade():
    conn = op.get_bind()
    existing = {c['name'] for c in sa.inspect(conn).get_columns('vpn_devices')}
    if 'last_rx_counter' not in existing:
        op.add_column('vpn_devices', sa.Column('last_rx_counter', sa.BigInteger(), nullable=False, server_default='0'))
    if 'last_tx_counter' not in existing:
        op.add_column('vpn_devices', sa.Column('last_tx_counter', sa.BigInteger(), nullable=False, server_default='0'))


def downgrade():
    op.drop_column('vpn_devices', 'last_rx_counter')
    op.drop_column('vpn_devices', 'last_tx_counter')
