"""0010 - acl_rule is_active flag and nullable group_id for global rules

Revision ID: 0010
Revises: 0009
Create Date: 2026-06-04
"""
from alembic import op
import sqlalchemy as sa

revision = '0010'
down_revision = '0009'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('acl_rules') as batch_op:
        # Toggle flag — existing rules default to active
        batch_op.add_column(
            sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.text('1'))
        )
        # Allow NULL group_id so a rule can be "global" (applies to all groups)
        batch_op.alter_column(
            'group_id',
            existing_type=sa.Integer(),
            nullable=True
        )


def downgrade():
    with op.batch_alter_table('acl_rules') as batch_op:
        batch_op.drop_column('is_active')
        batch_op.alter_column(
            'group_id',
            existing_type=sa.Integer(),
            nullable=False
        )
