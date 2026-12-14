"""The container sees only the /etc/openvpn paths it needs (docker-compose.yml).

1. The compose file never mounts the whole /etc/openvpn: it holds the CA
   private key and server.conf, which OpenVPN runs as root.
2. push-routes.conf lives in its own directory (atomic tmp+rename needs one).
3. The startup check names every missing or unusable path.
"""
import os
from pathlib import Path

import re

from backend.app import main
from backend.app.config import settings

REPO = Path(__file__).resolve().parents[2]


def _volumes():
    # PyYAML is not a dependency; volume entries are plain "- src:dst[:ro]" lines.
    text = (REPO / "docker-compose.yml").read_text()
    return re.findall(r"^\s*-\s+(/[^\s#]+:[^\s#]+)", text, flags=re.M)


def test_compose_mounts_only_needed_openvpn_paths():
    vols = _volumes()
    openvpn = [v for v in vols if v.startswith("/etc/openvpn")]
    assert not any(v.split(":")[0].rstrip("/") == "/etc/openvpn" for v in openvpn), openvpn
    assert "/etc/openvpn/ca.crt:/etc/openvpn/ca.crt:ro" in openvpn
    assert "/etc/openvpn/ta.key:/etc/openvpn/ta.key:ro" in openvpn
    sources = {v.split(":")[0] for v in openvpn}
    assert sources == {"/etc/openvpn/ccd", "/etc/openvpn/panel",
                       "/etc/openvpn/ca.crt", "/etc/openvpn/ta.key"}


def test_push_routes_file_is_inside_a_mounted_directory():
    mounted_dirs = {v.split(":")[1] for v in _volumes()}
    assert os.path.dirname(settings.OPENVPN_PUSH_ROUTES_FILE) in mounted_dirs


def test_host_path_problems_names_missing_paths(tmp_path, monkeypatch):
    ccd, panel = tmp_path / "ccd", tmp_path / "panel"
    ccd.mkdir()
    panel.mkdir()
    (tmp_path / "ca.crt").write_text("x")
    (tmp_path / "ta.key").write_text("x")
    monkeypatch.setattr(settings, "OPENVPN_CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "OPENVPN_CCD_DIR", str(ccd))
    monkeypatch.setattr(settings, "OPENVPN_PUSH_ROUTES_FILE", str(panel / "push-routes.conf"))
    assert main.host_path_problems() == []

    (tmp_path / "ta.key").unlink()
    panel.rmdir()
    problems = main.host_path_problems()
    assert len(problems) == 2
    assert any("ta.key" in p for p in problems)
    assert any("push-routes" in p for p in problems)
