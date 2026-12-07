"""Add many-to-many user access profiles.

Revision ID: 0017
Revises: 0016
Create Date: 2026-06-10
"""
from alembic import op
import sqlalchemy as sa

revision = '0017'
down_revision = '0016'
branch_labels = None
depends_on = None


def upgrade():
    conn = op.get_bind()
    existing_tables = sa.inspect(conn).get_table_names()
    if 'vpn_user_groups' not in existing_tables:
        op.create_table(
            'vpn_user_groups',
            sa.Column('user_id', sa.Integer(), sa.ForeignKey('vpn_users.id', ondelete='CASCADE'), primary_key=True),
            sa.Column('group_id', sa.Integer(), sa.ForeignKey('groups.id', ondelete='CASCADE'), primary_key=True),
        )

    op.execute("""
        INSERT OR IGNORE INTO vpn_user_groups (user_id, group_id)
        SELECT id, group_id FROM vpn_users WHERE group_id IS NOT NULL
    """)


def downgrade():
    conn = op.get_bind()
    existing_tables = sa.inspect(conn).get_table_names()
    if 'vpn_user_groups' in existing_tables:
        op.drop_table('vpn_user_groups')
