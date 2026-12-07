"""Add port and protocol columns to acl_rules

Revision ID: 0009
Revises: 0008
Create Date: 2026-06-04
"""
from alembic import op
import sqlalchemy as sa

revision = '0009'
down_revision = '0008'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('acl_rules', sa.Column('port', sa.Integer(), nullable=True))
    op.add_column('acl_rules', sa.Column('protocol', sa.String(), nullable=True))  # 'tcp' | 'udp' | NULL = both


def downgrade():
    op.drop_column('acl_rules', 'port')
    op.drop_column('acl_rules', 'protocol')
