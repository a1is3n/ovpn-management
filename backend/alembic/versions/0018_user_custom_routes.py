"""Add custom_routes to vpn_users for per-user CCD route overrides.

Revision ID: 0018
Revises: 0017
Create Date: 2026-06-10
"""
from alembic import op
import sqlalchemy as sa

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "vpn_users",
        sa.Column("custom_routes", sa.String(), nullable=True, server_default=""),
    )


def downgrade():
    op.drop_column("vpn_users", "custom_routes")
