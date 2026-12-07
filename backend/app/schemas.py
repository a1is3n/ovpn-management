import datetime
import re
from typing import Annotated, Optional, List
from pydantic import AfterValidator, BaseModel, EmailStr, Field, field_validator, TypeAdapter

_email_adapter = TypeAdapter(EmailStr)

# VPN user addresses are stored and looked up lower-case. EmailStr only
# lower-cases the domain, and SQLite's = is case-sensitive, so "Ali@x" and
# "ali@x" were two accounts and a differently typed address failed login.
LowerEmail = Annotated[EmailStr, AfterValidator(str.lower)]
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{3,64}$")


def validate_optional_email(v) -> Optional[str]:
    """Validate an email, allowing empty/None (used to clear the field)."""
    if v is None:
        return None
    v = str(v).strip()
    if not v:
        return None
    try:
        return _email_adapter.validate_python(v)
    except Exception:
        raise ValueError("Geçerli bir e-posta adresi girin")


def validate_username(v: str) -> str:
    v = (v or "").strip()
    if not _USERNAME_RE.fullmatch(v):
        raise ValueError("Kullanıcı adı 3-64 karakter olmalı; yalnızca harf, rakam ve . _ @ - karakterleri")
    return v


def validate_full_name(v) -> Optional[str]:
    """Validate an optional display name: trims, caps length, strips control chars.

    Rendered in emails (HTML-escaped) and connection JSON, so this is about
    sanity/DoS bounds rather than injection — but without a cap an arbitrarily
    large value would be accepted and stored.
    """
    if v is None:
        return None
    v = str(v).strip()
    if not v:
        return None
    if len(v) > 128:
        raise ValueError("Ad 128 karakterden uzun olamaz")
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError("Ad kontrol karakteri içeremez")
    return v


def validate_user_notes(v) -> Optional[str]:
    """Validate an optional admin note: trims, caps length, strips control chars
    (newlines allowed — it's a free-text description)."""
    if v is None:
        return None
    v = str(v).strip()
    if not v:
        return None
    if len(v) > 500:
        raise ValueError("Not 500 karakterden uzun olamaz")
    if any((ord(c) < 32 and c not in "\n\r\t") or ord(c) == 127 for c in v):
        raise ValueError("Not kontrol karakteri içeremez")
    return v


def validate_group_name(v: str) -> str:
    v = (v or "").strip()
    if not v:
        raise ValueError("Grup adı boş olamaz")
    if len(v) > 64:
        raise ValueError("Grup adı 64 karakterden uzun olamaz")
    if any(ord(c) < 32 for c in v):
        raise ValueError("Grup adı kontrol karakteri içeremez")
    return v


def validate_group_description(v) -> Optional[str]:
    """Validate an optional profile description (same bounds as the name)."""
    if v is None:
        return None
    v = str(v).strip()
    if not v:
        return None
    if len(v) > 255:
        raise ValueError("Açıklama 255 karakterden uzun olamaz")
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError("Açıklama kontrol karakteri içeremez")
    return v


class AclRuleBase(BaseModel):
    target_network: str = Field(..., description="CIDR e.g. 10.20.30.0/24")
    action: str = Field("ALLOW", description="ALLOW or DENY")
    # Bounded: priority only orders rules within a chain, and an unbounded int
    # would be accepted and stored straight from the request body.
    priority: int = Field(100, ge=0, le=65535)
    port: Optional[int] = Field(None, description="Destination port (None = all ports)")
    port_spec: Optional[str] = Field(None, description="Destination ports: 443, 80,443, 8000-8010, or mixed")
    protocol: Optional[str] = Field(None, description="tcp | udp | None (both)")
    is_active: bool = True
    description: Optional[str] = Field(None, description="Why the rule exists (optional, panel-only)")

    @field_validator("description")
    @classmethod
    def _description_valid(cls, v):
        return validate_group_description(v)


class AclRuleCreate(AclRuleBase):
    group_id: Optional[int] = None


class AclRuleUpdate(BaseModel):
    """Partial update for an ACL rule.

    Every field is optional with NO default-on-omit semantics: the router applies
    only the keys actually present in the request body (``model_dump(exclude_unset=True)``).
    This keeps PATCH from silently resetting unsent fields — e.g. editing a rule's
    port must NOT flip a previously-disabled rule back to active, nor relocate a
    group-scoped rule to global just because ``group_id`` was omitted.
    """
    group_id: Optional[int] = None
    target_network: Optional[str] = None
    action: Optional[str] = None
    priority: Optional[int] = Field(None, ge=0, le=65535)
    port: Optional[int] = None
    port_spec: Optional[str] = None
    protocol: Optional[str] = None
    is_active: Optional[bool] = None
    description: Optional[str] = None  # sent as null/"" → clears it

    @field_validator("description")
    @classmethod
    def _description_valid(cls, v):
        return validate_group_description(v)


class AclRuleOut(AclRuleBase):
    id: int
    group_id: Optional[int] = None

    class Config:
        from_attributes = True


class GroupCreate(BaseModel):
    name: str
    description: Optional[str] = None

    @field_validator("name")
    @classmethod
    def _name_valid(cls, v: str) -> str:
        return validate_group_name(v)

    @field_validator("description")
    @classmethod
    def _description_valid(cls, v):
        return validate_group_description(v)


class GroupUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None

    @field_validator("name")
    @classmethod
    def _name_valid(cls, v):
        return validate_group_name(v) if v is not None else None

    @field_validator("description")
    @classmethod
    def _description_valid(cls, v):
        return validate_group_description(v)


class AclRuleRestoreRequest(BaseModel):
    """Undo an ACL rule change recorded in the audit log (C2 rollback).

    Given the SystemLog id of an ACL_RULE_* event, the router restores the rule's
    pre-change snapshot (or, for a CREATE, removes the rule that was created).
    """
    log_id: int


class AclSimulationRequest(BaseModel):
    """Read-only policy probe: would `device_id` reach `dest_ip[:port/proto]`?"""
    device_id: int
    dest_ip: str = Field(..., description="IPv4 destination, e.g. 10.20.0.5")
    port: Optional[int] = Field(None, description="Destination port (None = any)")
    protocol: Optional[str] = Field(None, description="tcp | udp | None (any)")

    @field_validator("port")
    @classmethod
    def _port_valid(cls, v):
        if v is not None and not (1 <= v <= 65535):
            raise ValueError("Port 1-65535 aralığında olmalı")
        return v

    @field_validator("protocol")
    @classmethod
    def _proto_valid(cls, v):
        if v is None:
            return None
        v = v.strip().lower()
        if v == "":
            return None
        if v not in ("tcp", "udp"):
            raise ValueError("Protokol tcp, udp veya boş olmalı")
        return v


class AclSimulationOut(BaseModel):
    allowed: bool
    decision: str          # "ACCEPT" | "REJECT"
    reason: str
    device_id: int
    device_name: str
    device_username: str
    device_ip: str
    user_email: Optional[str] = None
    group_id: Optional[int] = None
    group_name: Optional[str] = None
    dest_ip: str
    port: Optional[int] = None
    protocol: Optional[str] = None
    matched_rule: Optional[dict] = None
    trace: List[dict] = Field(default_factory=list)


class GroupBasicOut(BaseModel):
    id: int
    name: str

    class Config:
        from_attributes = True


class GroupOut(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    acl_rules: List[AclRuleOut] = []

    class Config:
        from_attributes = True


_DEVICE_NAME_UNSAFE = set('\n\r\t\x00/\\:*?"<>|`$;&(){}[]!^%')


def validate_device_name(name: str) -> str:
    """Shared validation for device names used in both create and rename paths.
    Blocks chars that could inject into .ovpn config lines or cause ZIP path traversal."""
    name = name.strip()
    if not name:
        raise ValueError("Cihaz adı boş olamaz")
    if len(name) > 64:
        raise ValueError("Cihaz adı 64 karakterden uzun olamaz")
    if any(c in _DEVICE_NAME_UNSAFE for c in name):
        raise ValueError("Cihaz adı geçersiz karakter içeriyor (path/shell metakarakterleri yasak)")
    return name


class VpnDeviceCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=64, description="Human-readable device name (e.g. 'Laptop')")
    # device_username is generated server-side from user email + device name
    # assigned_ip is allocated server-side from OPENVPN_SUBNET

    @field_validator("name")
    @classmethod
    def name_safe(cls, v: str) -> str:
        return validate_device_name(v)


class VpnDeviceOut(BaseModel):
    id: int
    name: str
    device_username: str
    assigned_ip: str
    is_active: bool
    last_seen_at: Optional[datetime.datetime] = None
    lifetime_rx_bytes: int = 0
    lifetime_tx_bytes: int = 0
    created_at: Optional[datetime.datetime] = None

    class Config:
        from_attributes = True


class VpnUserCreate(BaseModel):
    email: LowerEmail
    full_name: Optional[str] = None
    notes: Optional[str] = None
    # None → global MAX_DEVICES_PER_USER. Bounded so a typo can't hand out the
    # whole /24 IP pool to one account.
    max_devices: Optional[int] = Field(None, ge=1, le=250)
    group_id: Optional[int] = None
    group_ids: List[int] = Field(default_factory=list)
    portal_can_create_devices: bool = False
    portal_can_delete_devices: bool = False
    custom_routes: Optional[str] = None

    @field_validator("full_name")
    @classmethod
    def _full_name_valid(cls, v):
        return validate_full_name(v)

    @field_validator("notes")
    @classmethod
    def _notes_valid(cls, v):
        return validate_user_notes(v)


class VpnUserUpdate(BaseModel):
    email: Optional[LowerEmail] = None
    full_name: Optional[str] = None
    notes: Optional[str] = None
    max_devices: Optional[int] = Field(None, ge=1, le=250)  # null → varsayılana döner
    is_active: Optional[bool] = None
    group_id: Optional[int] = None
    group_ids: Optional[List[int]] = None
    portal_can_create_devices: Optional[bool] = None
    portal_can_delete_devices: Optional[bool] = None
    custom_routes: Optional[str] = None

    @field_validator("full_name")
    @classmethod
    def _full_name_valid(cls, v):
        return validate_full_name(v)

    @field_validator("notes")
    @classmethod
    def _notes_valid(cls, v):
        return validate_user_notes(v)


class VpnUserOut(BaseModel):
    id: int
    email: str
    full_name: Optional[str] = None
    notes: Optional[str] = None
    max_devices: Optional[int] = None      # None → effective_device_limit kullanılır
    device_limit: Optional[int] = None     # yürürlükteki sayı (hesap değeri ya da varsayılan)
    is_active: bool
    group_id: Optional[int] = None
    portal_can_create_devices: bool = False
    portal_can_delete_devices: bool = False
    custom_routes: Optional[str] = None
    group: Optional[GroupBasicOut] = None
    groups: List[GroupBasicOut] = Field(default_factory=list)
    devices: List[VpnDeviceOut] = Field(default_factory=list)
    created_at: Optional[datetime.datetime] = None
    # Set only on creation — the one chance to capture the passcode before it
    # becomes an irreversible bcrypt hash. Never populated on reads.
    one_time_passcode: Optional[str] = None
    # Creation-only: whether the credentials email actually went out.
    credentials_emailed: Optional[bool] = None

    class Config:
        from_attributes = True


class PaginatedUsersOut(BaseModel):
    items: List[VpnUserOut]
    total: int
    page: int
    page_size: int
    total_pages: int


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class AdminUserOut(BaseModel):
    id: int
    username: str
    role: str
    email: Optional[str] = None
    totp_enabled: bool
    is_active: bool

    class Config:
        from_attributes = True


class TrafficSnapshotOut(BaseModel):
    device_username: str
    rx_bytes: int
    tx_bytes: int
    is_active: bool
    recorded_at: Optional[datetime.datetime] = None

    class Config:
        from_attributes = True


class ActiveConnectionInfo(BaseModel):
    device_username: str
    real_address: str
    virtual_ip: str
    rx_bytes: int
    tx_bytes: int
    connected_since: Optional[str] = None
    # Enriched from DB
    user_email: Optional[str] = None
    user_full_name: Optional[str] = None
    device_name: Optional[str] = None
    group_name: Optional[str] = None
