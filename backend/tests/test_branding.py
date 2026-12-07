"""BRAND_NAME: the display name comes from config, not from the code.

The SPA reads it from index.html, which the backend fills in when serving it,
so a rename is a restart, not a rebuild.
"""
import urllib.parse

import pytest

from backend.app.config import brand_slug, settings


@pytest.fixture
def brand(monkeypatch):
    monkeypatch.setattr(settings, "BRAND_NAME", 'Acme <VPN> & "Co"')
    return settings.BRAND_NAME


def test_index_placeholders_are_filled_and_escaped(brand):
    from backend.app.main import render_index

    page = render_index('<title>__BRAND_NAME__</title><meta name="application-name" content="__BRAND_NAME__">')
    assert "__BRAND_NAME__" not in page
    assert "<title>Acme &lt;VPN&gt; &amp; &quot;Co&quot;</title>" in page
    assert 'content="Acme &lt;VPN&gt; &amp; &quot;Co&quot;"' in page


def test_manifest_follows_brand(app_client, brand):
    r = app_client.get("/manifest.json")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/manifest+json")
    body = r.json()
    assert body["name"] == brand
    assert body["short_name"] == brand
    assert body["start_url"] == "/"


def test_brand_slug(monkeypatch):
    monkeypatch.setattr(settings, "BRAND_NAME", "Acme VPN 2")
    assert brand_slug() == "acme-vpn-2"
    monkeypatch.setattr(settings, "BRAND_NAME", "Ğüş")
    assert brand_slug() == "vpn"


def test_totp_issuer_is_the_brand(app_client, admin_headers, monkeypatch):
    monkeypatch.setattr(settings, "BRAND_NAME", "Acme VPN")
    uri = app_client.get("/api/admin/totp/setup", headers=admin_headers).json()["otpauth_uri"]
    assert "issuer=Acme%20VPN" in uri or "issuer=" + urllib.parse.quote("Acme VPN") in uri
