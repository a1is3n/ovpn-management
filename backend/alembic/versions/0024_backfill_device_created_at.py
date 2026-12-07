"""Backfill vpn_devices.created_at from the device-creation log entries.

The column has existed since 0001 but was never written: the model declares
server_default=func.now() while the table was created without a DEFAULT, so
SQLAlchemy left the column out of every INSERT and the database had nothing to
fill in. Every row was NULL, and there was no way to tell when a device —
and therefore the profile handed to someone — was made.

The models now carry a client-side default too, which fixes new rows. For the
existing ones the creation events are the only honest source: DEVICE_CREATE and
the portal's PORTAL_ACTION both name the device_username. No device_username is
a substring of another (checked before running it), so matching on the name
anywhere in the details is unambiguous. Devices created before the logs existed
stay NULL rather than getting a made-up date.

Revision ID: 0024
Revises: 0023
Create Date: 2026-10-23
"""
from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        """
        UPDATE vpn_devices
           SET created_at = (
               SELECT MIN(l.timestamp)
                 FROM system_logs l
                WHERE l.event_type IN ('DEVICE_CREATE', 'PORTAL_ACTION')
                  AND l.details LIKE '%' || vpn_devices.device_username || '%'
           )
         WHERE created_at IS NULL
        """
    )


def downgrade():
    # The backfilled values are derived, not authored — dropping them loses
    # nothing that the logs don't still hold.
    pass
