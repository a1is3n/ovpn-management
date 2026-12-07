"""vpn_users.max_devices — per-account device limit (NULL = global default).

MAX_DEVICES_PER_USER is one number for everyone, but handheld-terminal accounts
(one user, one device per terminal) need far more than a person's laptop+phone.
Raising the global limit for them would raise it for everyone, so the limit
moves onto the account; NULL keeps following the env default.

Revision ID: 0023
Revises: 0022
Create Date: 2026-10-08
"""
from alembic import op
import sqlalchemy as sa

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("vpn_users", sa.Column("max_devices", sa.Integer(), nullable=True))


def downgrade():
    op.drop_column("vpn_users", "max_devices")
