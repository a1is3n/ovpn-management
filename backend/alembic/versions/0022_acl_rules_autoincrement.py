"""acl_rules: AUTOINCREMENT so a deleted rule's id is never handed to a new rule.

Audit snapshots (ACL_RULE_*) and the restore endpoint refer to rules by id.
Without AUTOINCREMENT SQLite reuses the highest freed rowid, so "restore the
rule with id N" could land on an unrelated, newer rule. SQLite can only add
AUTOINCREMENT by rebuilding the table; data and ids are copied as-is and the
sequence starts after the current max id.

Revision ID: 0022
Revises: 0021
Create Date: 2026-09-22
"""
from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("acl_rules", recreate="always",
                              table_kwargs={"sqlite_autoincrement": True}) as batch_op:
        pass


def downgrade():
    with op.batch_alter_table("acl_rules", recreate="always",
                              table_kwargs={"sqlite_autoincrement": False}) as batch_op:
        pass
