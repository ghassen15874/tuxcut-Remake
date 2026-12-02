"""
Unit tests for Traffic Shaper and Wondershaper Abstraction.
"""

import sys
from pathlib import Path
import pytest

server_dir = str(Path(__file__).resolve().parent.parent / "server")
if server_dir not in sys.path:
    sys.path.insert(0, server_dir)

from traffic_shaper import TrafficShaper, DEFAULT_PROFILES


def test_rate_validation():
    shaper = TrafficShaper()

    # Valid rates
    valid, msg, dl, ul = shaper.validate_rates(5000, 1000)
    assert valid is True
    assert dl == 5000
    assert ul == 1000

    # Minimum boundary
    valid, msg, dl, ul = shaper.validate_rates(32, 32)
    assert valid is True

    # Too low / zero / negative
    assert shaper.validate_rates(0, 1000)[0] is False
    assert shaper.validate_rates(5000, -100)[0] is False
    assert shaper.validate_rates(20, 1000)[0] is False

    # Exceeding 10 Gbps cap
    assert shaper.validate_rates(15_000_000, 1000)[0] is False

    # Non-numeric
    assert shaper.validate_rates("invalid", 1000)[0] is False
    assert shaper.validate_rates(None, 1000)[0] is False


def test_default_profiles_exist():
    assert "none" in DEFAULT_PROFILES
    assert "light" in DEFAULT_PROFILES
    assert "balanced" in DEFAULT_PROFILES
    assert "heavy" in DEFAULT_PROFILES

    assert DEFAULT_PROFILES["balanced"]["download_kbps"] == 5000
    assert DEFAULT_PROFILES["balanced"]["upload_kbps"] == 1000


def test_preview_commands():
    shaper = TrafficShaper()
    cmds = shaper.get_preview_commands("eth0", 8000, 2000)
    assert len(cmds) > 0

    # Verify that commands reference the target interface and rates
    cmd_strings = [" ".join(c) for c in cmds]
    assert any("eth0" in s for s in cmd_strings)
    assert any("2000kbit" in s or "2000" in s for s in cmd_strings)
    assert any("8000kbit" in s or "8000" in s for s in cmd_strings)


def test_dry_run_mode(monkeypatch):
    shaper = TrafficShaper()
    # Mock is_valid_iface so test runs regardless of system interface names
    monkeypatch.setattr("traffic_shaper.is_valid_iface", lambda iface: True)

    res = shaper.apply_shaping("eth0", 5000, 1000, dry_run=True)
    assert res["status"] == "success"
    assert res["dry_run"] is True
    assert res["download_kbps"] == 5000
    assert res["upload_kbps"] == 1000
    assert "commands" in res
    assert len(res["commands"]) > 0


def test_missing_backends_error(monkeypatch):
    shaper = TrafficShaper()
    shaper.wondershaper_bin = None
    shaper.tc_bin = None
    monkeypatch.setattr("traffic_shaper.is_valid_iface", lambda iface: True)

    res = shaper.apply_shaping("eth0", 5000, 1000, dry_run=False)
    assert res["status"] == "error"
    assert "No traffic shaping backend available" in res["msg"]
