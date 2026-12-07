"""Add email column to admin_users

Revision ID: 0003
Revises: 0002
Create Date: 2026-06-02
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '0003'
down_revision: Union[str, None] = '0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('admin_users', sa.Column('email', sa.String(), nullable=True))


def downgrade() -> None:
    op.drop_column('admin_users', 'email')
