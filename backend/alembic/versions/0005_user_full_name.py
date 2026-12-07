"""Add full_name to vpn_users

Revision ID: 0005
Revises: 0004
Create Date: 2026-06-03
"""
from alembic import op
import sqlalchemy as sa

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('vpn_users') as batch_op:
        batch_op.add_column(sa.Column('full_name', sa.String(), nullable=True))


def downgrade():
    with op.batch_alter_table('vpn_users') as batch_op:
        batch_op.drop_column('full_name')
