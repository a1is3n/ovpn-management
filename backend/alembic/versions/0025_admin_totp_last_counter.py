"""admin_users.totp_last_counter — last accepted TOTP time step.

A code stays valid for about 90 seconds (valid_window=1) and nothing recorded
that it had been used, so a code seen over a shoulder or through a phishing
proxy could open a second session. Accepting only a time step later than the
last one makes every code single-use.

Revision ID: 0025
Revises: 0024
Create Date: 2026-12-14
"""
from alembic import op
import sqlalchemy as sa

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("admin_users", sa.Column("totp_last_counter", sa.Integer(), nullable=True))


def downgrade():
    op.drop_column("admin_users", "totp_last_counter")
