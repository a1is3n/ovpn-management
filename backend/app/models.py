from sqlalchemy import Column, Integer, String, Boolean, Float, ForeignKey, DateTime, Date, BigInteger, Text, Table, UniqueConstraint
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from backend.app.database import Base


vpn_user_groups = Table(
    "vpn_user_groups",
    Base.metadata,
    Column("user_id", Integer, ForeignKey("vpn_users.id", ondelete="CASCADE"), primary_key=True),
    Column("group_id", Integer, ForeignKey("groups.id", ondelete="CASCADE"), primary_key=True),
)


# created_at carries BOTH defaults deliberately. server_default alone made
# SQLAlchemy leave the column out of the INSERT and wait for the database to
# fill it in — but 0001 created these tables without a DEFAULT clause, so every
# row landed NULL. The client-side default
# puts the value in the INSERT and does not care what the table says.
class AdminUser(Base):
    __tablename__ = "admin_users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    role = Column(String, default="admin")  # "master" | "admin"
    email = Column(String, nullable=True)
    is_active = Column(Boolean, default=True)
    totp_secret = Column(String, nullable=True)
    totp_enabled = Column(Boolean, default=False)
    # Last accepted TOTP time step: a code at or below it is a replay.
    totp_last_counter = Column(Integer, nullable=True)
    # Bumped on password change/reset → invalidates all previously issued JWTs.
    token_version = Column(Integer, nullable=False, default=0, server_default="0")
    created_at = Column(DateTime(timezone=True), default=func.now(), server_default=func.now())

    trusted_devices = relationship("TrustedDevice", back_populates="admin", cascade="all, delete-orphan")
    recovery_codes = relationship("RecoveryCode", back_populates="admin", cascade="all, delete-orphan")
    reset_tokens = relationship("AdminResetToken", back_populates="admin", cascade="all, delete-orphan")


class TrustedDevice(Base):
    __tablename__ = "trusted_devices"
    id = Column(Integer, primary_key=True, index=True)
    admin_id = Column(Integer, ForeignKey("admin_users.id"), nullable=False)
    token_hash = Column(String, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=func.now(), server_default=func.now())

    admin = relationship("AdminUser", back_populates="trusted_devices")


class RecoveryCode(Base):
    __tablename__ = "recovery_codes"
    id = Column(Integer, primary_key=True, index=True)
    admin_id = Column(Integer, ForeignKey("admin_users.id"), nullable=False)
    code_hash = Column(String, nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=func.now(), server_default=func.now())

    admin = relationship("AdminUser", back_populates="recovery_codes")


class AdminResetToken(Base):
    __tablename__ = "admin_reset_tokens"
    id = Column(Integer, primary_key=True, index=True)
    admin_id = Column(Integer, ForeignKey("admin_users.id"), nullable=False, index=True)
    token_hash = Column(String, unique=True, index=True, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=func.now(), server_default=func.now())

    admin = relationship("AdminUser", back_populates="reset_tokens")


class Group(Base):
    __tablename__ = "groups"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False)
    description = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=func.now(), server_default=func.now())

    users = relationship("VpnUser", back_populates="group")
    profile_users = relationship("VpnUser", secondary=vpn_user_groups, back_populates="groups")
    acl_rules = relationship("AclRule", back_populates="group", cascade="all, delete-orphan")


class VpnUser(Base):
    __tablename__ = "vpn_users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    full_name = Column(String, nullable=True)
    passcode_hash = Column(String, nullable=False)
    is_active = Column(Boolean, default=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=True)
    portal_can_create_devices = Column(Boolean, nullable=False, default=False, server_default="0")
    portal_can_delete_devices = Column(Boolean, nullable=False, default=False, server_default="0")
    custom_routes = Column(String, nullable=True, default="", server_default="")
    # Admin-visible free-text note/description (never shown in the portal).
    notes = Column(String, nullable=True)
    # Per-account device cap; NULL → settings.MAX_DEVICES_PER_USER.
    max_devices = Column(Integer, nullable=True)
    # Bumped on passcode change/reset → invalidates all previously issued portal JWTs.
    token_version = Column(Integer, nullable=False, default=0, server_default="0")
    created_at = Column(DateTime(timezone=True), default=func.now(), server_default=func.now())

    group = relationship("Group", back_populates="users")
    groups = relationship("Group", secondary=vpn_user_groups, back_populates="profile_users")
    devices = relationship("VpnDevice", back_populates="user", cascade="all, delete-orphan")

    @property
    def device_limit(self) -> int:
        """The cap actually in force (own value, else the global default)."""
        from backend.app.services.device_limits import effective_device_limit  # avoids an import cycle
        return effective_device_limit(self)


class VpnDevice(Base):
    """Represents an OpenVPN client device.

    Each device gets:
    - device_username: unique OpenVPN auth username (e.g. "alice_laptop")
      written to the CCD file for static IP assignment.
    - assigned_ip: pre-allocated from OPENVPN_SUBNET; written to CCD file.
    - The user authenticates with device_username + their passcode.
    """
    __tablename__ = "vpn_devices"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    user_id = Column(Integer, ForeignKey("vpn_users.id"), nullable=False)
    device_username = Column(String, unique=True, index=True, nullable=False)
    assigned_ip = Column(String, unique=True, index=True, nullable=False)
    is_active = Column(Boolean, default=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    lifetime_rx_bytes = Column(BigInteger, default=0)
    lifetime_tx_bytes = Column(BigInteger, default=0)
    # Last polled management-interface counters — used to accumulate lifetime
    # traffic incrementally (restart-safe; survives across sessions & restarts).
    last_rx_counter = Column(BigInteger, default=0)
    last_tx_counter = Column(BigInteger, default=0)
    created_at = Column(DateTime(timezone=True), default=func.now(), server_default=func.now())

    user = relationship("VpnUser", back_populates="devices")


class AclRule(Base):
    __tablename__ = "acl_rules"
    # Never reuse ids: audit snapshots and restores refer to rules by id (0022).
    __table_args__ = {"sqlite_autoincrement": True}
    id = Column(Integer, primary_key=True, index=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=True)  # NULL = global
    target_network = Column(String, nullable=False)
    action = Column(String, nullable=False, default="ALLOW")  # "ALLOW" | "DENY"
    priority = Column(Integer, default=100)
    port = Column(Integer, nullable=True)
    port_spec = Column(String, nullable=True)  # "443" | "80,443" | "8000-8010" | mixed
    protocol = Column(String, nullable=True)  # "tcp" | "udp" | None (both)
    is_active = Column(Boolean, default=True)
    # Why the rule exists. Panel-only — never rendered into the nft ruleset.
    description = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=func.now(), server_default=func.now())

    group = relationship("Group", back_populates="acl_rules")


class TrafficSnapshot(Base):
    """Point-in-time traffic sample for a connected OpenVPN device."""
    __tablename__ = "traffic_snapshots"
    id = Column(Integer, primary_key=True, index=True)
    device_username = Column(String, index=True, nullable=False)
    rx_bytes = Column(BigInteger, default=0)
    tx_bytes = Column(BigInteger, default=0)
    is_active = Column(Boolean, default=False)
    recorded_at = Column(DateTime(timezone=True), server_default=func.now())


class VpnDailyUsage(Base):
    """Per-user, per-device daily usage rollup fed by the management poller."""
    __tablename__ = "vpn_daily_usage"
    __table_args__ = (
        UniqueConstraint("usage_date", "user_id", "device_id", name="uq_vpn_daily_usage_day_user_device"),
    )

    id = Column(Integer, primary_key=True, index=True)
    usage_date = Column(Date, nullable=False, index=True)
    user_id = Column(Integer, nullable=False, index=True)
    user_email = Column(String, nullable=True)
    device_id = Column(Integer, nullable=False, index=True)
    device_name_snapshot = Column(String, nullable=False)
    device_username = Column(String, nullable=False, index=True)
    connection_count = Column(Integer, nullable=False, default=0, server_default="0")
    rx_bytes = Column(BigInteger, nullable=False, default=0, server_default="0")
    tx_bytes = Column(BigInteger, nullable=False, default=0, server_default="0")
    last_session_key = Column(String, nullable=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=func.now(), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class SystemSetting(Base):
    __tablename__ = "system_settings"
    id = Column(Integer, primary_key=True, index=True)
    key = Column(String, unique=True, index=True, nullable=False)
    value = Column(Text, nullable=True)


class SystemLog(Base):
    __tablename__ = "system_logs"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    event_type = Column(String, nullable=False, index=True)
    severity = Column(String, nullable=False, default="INFO")
    actor = Column(String, nullable=True)
    device_name = Column(String, nullable=True)
    ip_address = Column(String, nullable=True)
    details = Column(Text, nullable=True)
