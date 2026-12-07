"""The field tablet fleet: one profile per physical device.

A shared profile is the production failure this script exists to end
(duplicate-cn is off, so two tablets on one profile kick each other in a loop).
The names are baked into device_username at creation and cannot be changed
afterwards by renaming, so the list format and the name shape are pinned here.
The real list lives outside the repository (data/tablet_fleet.txt); the tests
use the example file shipped next to the script.
"""
import importlib.util
import pathlib

import pytest

from backend.app.schemas import validate_device_name
from backend.app.services.openvpn_manager import generate_device_username

_SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "scripts"
_spec = importlib.util.spec_from_file_location("bulk_create_tablets", _SCRIPTS / "bulk_create_tablets.py")
bulk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bulk)

EXAMPLE = str(_SCRIPTS / "tablet_fleet.example.txt")


def test_list_file_skips_comments_and_blank_lines(tmp_path):
    f = tmp_path / "fleet.txt"
    f.write_text("# header\n\nB-SiteA-01\nF-Shipping-01  # trailing comment\n   \nM-Store-01\n", encoding="utf-8")
    assert bulk.fleet_names(str(f)) == ["B-SiteA-01", "F-Shipping-01", "M-Store-01"]


def test_duplicate_names_are_refused(tmp_path):
    f = tmp_path / "fleet.txt"
    f.write_text("B-SiteA-01\nB-SiteA-01\n", encoding="utf-8")
    with pytest.raises(ValueError, match="B-SiteA-01"):
        bulk.fleet_names(str(f))


def test_example_names_pass_device_validation():
    names = bulk.fleet_names(EXAMPLE)
    assert names
    for name in names:
        assert validate_device_name(name) == name


def test_usernames_stay_readable_and_collision_free():
    """ASCII names keep the generated username legible.

    The username is lowercased and slugified, so 'B-SiteA-01' becomes
    'fleet_b_sitea_01'. 'İstanbul' would lowercase to a dotted i, which the
    slugifier turns into 'i_stanbul' — hence the ASCII advice in the example.
    """
    names = bulk.fleet_names(EXAMPLE)
    existing: set[str] = set()
    for name in names:
        username = generate_device_username("fleet@example.com", name, existing)
        assert username == f"fleet_{name.lower().replace('-', '_')}", username
        existing.add(username)
    assert len(existing) == len(names)
