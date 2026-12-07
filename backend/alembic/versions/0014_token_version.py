"""Add token_version to admin_users + vpn_users (JWT invalidation on credential change)

Bumping token_version invalidates every previously issued access/portal JWT for
that principal, so a password/passcode change (or reset) immediately logs out
all existing sessions instead of letting a stolen 24h token live to expiry.

Revision ID: 0014
Revises: 0013
Create Date: 2026-06-08
"""
from alembic import op
import sqlalchemy as sa

revision = '0014'
down_revision = '0013'
branch_labels = None
depends_on = None


def upgrade():
    conn = op.get_bind()
    for table in ("admin_users", "vpn_users"):
        existing = {c['name'] for c in sa.inspect(conn).get_columns(table)}
        if 'token_version' not in existing:
            op.add_column(table, sa.Column('token_version', sa.Integer(), nullable=False, server_default='0'))


def downgrade():
    op.drop_column('vpn_users', 'token_version')
    op.drop_column('admin_users', 'token_version')
