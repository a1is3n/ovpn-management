"""Add description to acl_rules — why the rule exists (panel-only, never rendered into nft).

Revision ID: 0021
Revises: 0020
Create Date: 2026-09-22
"""
from alembic import op
import sqlalchemy as sa

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "acl_rules",
        sa.Column("description", sa.String(), nullable=True),
    )


def downgrade():
    op.drop_column("acl_rules", "description")
