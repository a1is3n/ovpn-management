"""IP pool — the server gateway (first usable host) must never be handed out."""
from backend.app.services import ip_pool


def test_usable_ips_skip_gateway():
    ips = ip_pool.get_all_usable_ips()
    # OPENVPN_SUBNET defaults to 10.9.0.0/24 → gateway 10.9.0.1 reserved
    assert "10.9.0.1" not in ips
    assert ips[0] == "10.9.0.2"
    assert "10.9.0.254" in ips
