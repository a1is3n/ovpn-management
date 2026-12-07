"""Add per-user portal device management permissions.

Revision ID: 0016
Revises: 0015
Create Date: 2026-06-10
"""
from alembic import op
import sqlalchemy as sa

revision = '0016'
down_revision = '0015'
branch_labels = None
depends_on = None


def upgrade():
    conn = op.get_bind()
    existing = {c['name'] for c in sa.inspect(conn).get_columns('vpn_users')}
    if 'portal_can_create_devices' not in existing:
        op.add_column('vpn_users', sa.Column(
            'portal_can_create_devices',
            sa.Boolean(),
            nullable=False,
            server_default=sa.text('0'),
        ))
    if 'portal_can_delete_devices' not in existing:
        op.add_column('vpn_users', sa.Column(
            'portal_can_delete_devices',
            sa.Boolean(),
            nullable=False,
            server_default=sa.text('0'),
        ))


def downgrade():
    conn = op.get_bind()
    existing = {c['name'] for c in sa.inspect(conn).get_columns('vpn_users')}
    if 'portal_can_delete_devices' in existing:
        op.drop_column('vpn_users', 'portal_can_delete_devices')
    if 'portal_can_create_devices' in existing:
        op.drop_column('vpn_users', 'portal_can_create_devices')
