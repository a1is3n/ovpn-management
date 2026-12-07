"""Add per-device daily VPN usage rollups.

Revision ID: 0019
Revises: 0018
Create Date: 2026-06-10
"""
from alembic import op
import sqlalchemy as sa

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "vpn_daily_usage",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("usage_date", sa.Date(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("user_email", sa.String(), nullable=True),
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("device_name_snapshot", sa.String(), nullable=False),
        sa.Column("device_username", sa.String(), nullable=False),
        sa.Column("connection_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("rx_bytes", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("tx_bytes", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("last_session_key", sa.String(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("usage_date", "user_id", "device_id", name="uq_vpn_daily_usage_day_user_device"),
    )
    op.create_index(op.f("ix_vpn_daily_usage_id"), "vpn_daily_usage", ["id"], unique=False)
    op.create_index(op.f("ix_vpn_daily_usage_usage_date"), "vpn_daily_usage", ["usage_date"], unique=False)
    op.create_index(op.f("ix_vpn_daily_usage_user_id"), "vpn_daily_usage", ["user_id"], unique=False)
    op.create_index(op.f("ix_vpn_daily_usage_device_id"), "vpn_daily_usage", ["device_id"], unique=False)
    op.create_index(op.f("ix_vpn_daily_usage_device_username"), "vpn_daily_usage", ["device_username"], unique=False)


def downgrade():
    op.drop_index(op.f("ix_vpn_daily_usage_device_username"), table_name="vpn_daily_usage")
    op.drop_index(op.f("ix_vpn_daily_usage_device_id"), table_name="vpn_daily_usage")
    op.drop_index(op.f("ix_vpn_daily_usage_user_id"), table_name="vpn_daily_usage")
    op.drop_index(op.f("ix_vpn_daily_usage_usage_date"), table_name="vpn_daily_usage")
    op.drop_index(op.f("ix_vpn_daily_usage_id"), table_name="vpn_daily_usage")
    op.drop_table("vpn_daily_usage")
