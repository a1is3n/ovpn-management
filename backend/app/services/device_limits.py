"""How many devices an account may have."""
from backend.app.config import settings


def effective_device_limit(user) -> int:
    """Per-account cap, falling back to the global env default.

    `vpn_users.max_devices` is NULL for ordinary accounts (a laptop and a phone);
    handheld-terminal accounts carry one device per terminal and get their own
    number, without raising the limit for everyone.
    """
    return user.max_devices or settings.MAX_DEVICES_PER_USER
