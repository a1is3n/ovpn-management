"""Add ACL rule port_spec for multi-port and range expressions.

Revision ID: 0015
Revises: 0014
Create Date: 2026-06-08
"""
from alembic import op
import sqlalchemy as sa

revision = '0015'
down_revision = '0014'
branch_labels = None
depends_on = None


def upgrade():
    conn = op.get_bind()
    existing = {c['name'] for c in sa.inspect(conn).get_columns('acl_rules')}
    if 'port_spec' not in existing:
        op.add_column('acl_rules', sa.Column('port_spec', sa.String(), nullable=True))

    # Backfill legacy single-port rows so every renderer can prefer port_spec.
    op.execute("UPDATE acl_rules SET port_spec = CAST(port AS TEXT) WHERE port IS NOT NULL AND port_spec IS NULL")


def downgrade():
    conn = op.get_bind()
    existing = {c['name'] for c in sa.inspect(conn).get_columns('acl_rules')}
    if 'port_spec' in existing:
        op.drop_column('acl_rules', 'port_spec')
