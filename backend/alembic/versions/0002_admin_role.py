"""Add role column to admin_users

Revision ID: 0002
Revises: 0001
Create Date: 2026-06-02
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '0002'
down_revision: Union[str, None] = '0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('admin_users', sa.Column('role', sa.String(), nullable=True))
    # Assign master to the first (lowest id) admin, admin to the rest
    op.execute(
        "UPDATE admin_users SET role = CASE "
        "WHEN id = (SELECT MIN(id) FROM admin_users) THEN 'master' "
        "ELSE 'admin' END"
    )


def downgrade() -> None:
    op.drop_column('admin_users', 'role')
