"""Initial schema — OpenVPN edition (device_username instead of public_key)

Revision ID: 0001
Revises:
Create Date: 2026-06-04
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '0001'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'admin_users',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('username', sa.String(), nullable=False),
        sa.Column('password_hash', sa.String(), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_admin_users_id', 'admin_users', ['id'], unique=False)
    op.create_index('ix_admin_users_username', 'admin_users', ['username'], unique=True)

    op.create_table(
        'groups',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('description', sa.String(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_groups_id', 'groups', ['id'], unique=False)
    op.create_index('ix_groups_name', 'groups', ['name'], unique=True)

    op.create_table(
        'vpn_users',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('email', sa.String(), nullable=False),
        sa.Column('passcode_hash', sa.String(), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=True),
        sa.Column('group_id', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['group_id'], ['groups.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_vpn_users_email', 'vpn_users', ['email'], unique=True)
    op.create_index('ix_vpn_users_id', 'vpn_users', ['id'], unique=False)

    op.create_table(
        'vpn_devices',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        # OpenVPN: device identified by username, not public key
        sa.Column('device_username', sa.String(), nullable=False),
        sa.Column('assigned_ip', sa.String(), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=True),
        sa.Column('last_seen_at', sa.DateTime(), nullable=True),
        sa.Column('lifetime_rx_bytes', sa.BigInteger(), nullable=True),
        sa.Column('lifetime_tx_bytes', sa.BigInteger(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['vpn_users.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_vpn_devices_id', 'vpn_devices', ['id'], unique=False)
    op.create_index('ix_vpn_devices_device_username', 'vpn_devices', ['device_username'], unique=True)
    op.create_index('ix_vpn_devices_assigned_ip', 'vpn_devices', ['assigned_ip'], unique=True)

    op.create_table(
        'acl_rules',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('group_id', sa.Integer(), nullable=True),
        sa.Column('target_network', sa.String(), nullable=False),
        sa.Column('action', sa.String(), nullable=False),
        sa.Column('priority', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(['group_id'], ['groups.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_acl_rules_id', 'acl_rules', ['id'], unique=False)

    op.create_table(
        'traffic_snapshots',
        sa.Column('id', sa.Integer(), nullable=False),
        # OpenVPN: identified by device_username, not peer_public_key
        sa.Column('device_username', sa.String(), nullable=False),
        sa.Column('rx_bytes', sa.BigInteger(), nullable=True),
        sa.Column('tx_bytes', sa.BigInteger(), nullable=True),
        sa.Column('is_active', sa.Boolean(), nullable=True),
        sa.Column('recorded_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_traffic_snapshots_id', 'traffic_snapshots', ['id'], unique=False)
    op.create_index('ix_traffic_snapshots_device_username', 'traffic_snapshots', ['device_username'], unique=False)

    op.create_table(
        'system_settings',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('key', sa.String(), nullable=False),
        sa.Column('value', sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_system_settings_key', 'system_settings', ['key'], unique=True)
    op.create_index('ix_system_settings_id', 'system_settings', ['id'], unique=False)


def downgrade() -> None:
    op.drop_table('system_settings')
    op.drop_table('traffic_snapshots')
    op.drop_table('acl_rules')
    op.drop_table('vpn_devices')
    op.drop_table('vpn_users')
    op.drop_table('groups')
    op.drop_table('admin_users')
