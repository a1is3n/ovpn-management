"""Add one-time admin reset tokens

Revision ID: 0013
Revises: 0012
Create Date: 2026-06-08
"""
from alembic import op
import sqlalchemy as sa

revision = '0013'
down_revision = '0012'
branch_labels = None
depends_on = None


def upgrade():
    conn = op.get_bind()
    tables = set(sa.inspect(conn).get_table_names())
    if 'admin_reset_tokens' not in tables:
        op.create_table(
            'admin_reset_tokens',
            sa.Column('id', sa.Integer(), primary_key=True),
            sa.Column('admin_id', sa.Integer(), sa.ForeignKey('admin_users.id'), nullable=False),
            sa.Column('token_hash', sa.String(), nullable=False),
            sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
            sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
            sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        )
        op.create_index('ix_admin_reset_tokens_admin_id', 'admin_reset_tokens', ['admin_id'])
        op.create_index('ix_admin_reset_tokens_token_hash', 'admin_reset_tokens', ['token_hash'], unique=True)


def downgrade():
    op.drop_index('ix_admin_reset_tokens_token_hash', table_name='admin_reset_tokens')
    op.drop_index('ix_admin_reset_tokens_admin_id', table_name='admin_reset_tokens')
    op.drop_table('admin_reset_tokens')
