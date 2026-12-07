"""Add lifetime_rx_bytes and lifetime_tx_bytes to vpn_devices

Revision ID: 0008
Revises: 0007
Create Date: 2026-06-03
"""
from alembic import op
import sqlalchemy as sa

revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None


def upgrade():
    # In this project 0001 already creates vpn_devices WITH the lifetime
    # columns (WireGuard added them here in 0008). Guard against re-adding so a
    # fresh DB doesn't fail with "duplicate column name".
    conn = op.get_bind()
    existing = {c['name'] for c in sa.inspect(conn).get_columns('vpn_devices')}
    if 'lifetime_rx_bytes' not in existing:
        op.add_column('vpn_devices', sa.Column('lifetime_rx_bytes', sa.BigInteger(), nullable=False, server_default='0'))
    if 'lifetime_tx_bytes' not in existing:
        op.add_column('vpn_devices', sa.Column('lifetime_tx_bytes', sa.BigInteger(), nullable=False, server_default='0'))


def downgrade():
    op.drop_column('vpn_devices', 'lifetime_rx_bytes')
    op.drop_column('vpn_devices', 'lifetime_tx_bytes')
