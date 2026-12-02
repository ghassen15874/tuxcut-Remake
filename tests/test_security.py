"""
Unit tests for TuxCut Security Module.
"""

import os
import sys
from pathlib import Path
import pytest

# Ensure server module is importable
server_dir = str(Path(__file__).resolve().parent.parent / "server")
if server_dir not in sys.path:
    sys.path.insert(0, server_dir)

from security import (
    is_valid_ip, is_valid_mac, is_valid_iface, is_valid_cidr,
    get_or_create_auth_token, verify_auth_token,
    verify_request_host, verify_request_origin, register_allowed_port
)


def test_is_valid_ip():
    assert is_valid_ip("192.168.1.1") is True
    assert is_valid_ip("10.0.0.1") is True
    assert is_valid_ip("172.16.254.1") is True
    assert is_valid_ip("8.8.8.8") is True

    # Invalid IPs
    assert is_valid_ip("256.0.0.1") is False
    assert is_valid_ip("192.168.1") is False
    assert is_valid_ip("192.168.1.1.1") is False
    assert is_valid_ip("invalid") is False
    assert is_valid_ip("") is False
    assert is_valid_ip(None) is False
    assert is_valid_ip("224.0.0.1") is False  # Multicast rejected
    assert is_valid_ip("0.0.0.0") is False    # Unspecified rejected


def test_is_valid_mac():
    assert is_valid_mac("00:11:22:33:44:55") is True
    assert is_valid_mac("AA:BB:CC:DD:EE:FF") is True
    assert is_valid_mac("00-11-22-33-44-55") is True
    assert is_valid_mac("a1:b2:c3:d4:e5:f6") is True

    # Invalid MACs
    assert is_valid_mac("00:11:22:33:44") is False
    assert is_valid_mac("00:11:22:33:44:55:66") is False
    assert is_valid_mac("ZZ:11:22:33:44:55") is False
    assert is_valid_mac("") is False
    assert is_valid_mac(None) is False


def test_is_valid_iface():
    assert is_valid_iface("eth0", check_system=False) is True
    assert is_valid_iface("wlan0", check_system=False) is True
    assert is_valid_iface("enp3s0", check_system=False) is True

    # Loopback rejection by default
    assert is_valid_iface("lo", check_system=False, allow_loopback=False) is False
    assert is_valid_iface("lo", check_system=False, allow_loopback=True) is True

    # Invalid format / injection characters
    assert is_valid_iface("eth0; rm -rf /", check_system=False) is False
    assert is_valid_iface("eth0&&reboot", check_system=False) is False
    assert is_valid_iface("", check_system=False) is False
    assert is_valid_iface("a" * 25, check_system=False) is False


def test_is_valid_cidr():
    assert is_valid_cidr("192.168.1.0/24") is True
    assert is_valid_cidr("10.0.0.0/16") is True
    assert is_valid_cidr("172.16.0.0/20") is True
    assert is_valid_cidr("192.168.1.1/32") is True

    # Invalid CIDR
    assert is_valid_cidr("192.168.1.0/33") is False
    assert is_valid_cidr("invalid/24") is False
    assert is_valid_cidr("192.168.1.0") is False
    assert is_valid_cidr("") is False


def test_auth_token_generation_and_verification(tmp_path):
    token_file = tmp_path / "test_token"
    token = get_or_create_auth_token(str(token_file))

    assert len(token) == 64
    assert token_file.exists()
    assert token_file.read_text(encoding="utf-8").strip() == token

    # Check permission on file is 0600
    file_stat = token_file.stat()
    assert file_stat.st_mode & 0o777 == 0o600

    # Verification
    assert verify_auth_token(token, token) is True
    assert verify_auth_token("wrong_token", token) is False
    assert verify_auth_token("", token) is False
    assert verify_auth_token(None, token) is False


def test_host_header_verification():
    assert verify_request_host("127.0.0.1:8013") is True
    assert verify_request_host("localhost:8013") is True
    assert verify_request_host("127.0.0.1") is True
    assert verify_request_host("localhost") is True

    # DNS rebinding attack payloads
    assert verify_request_host("attacker.com") is False
    assert verify_request_host("evil.local") is False
    assert verify_request_host("192.168.1.100:8013") is False
    assert verify_request_host(None) is False


def test_origin_header_verification():
    # Non-browser requests (no Origin header) are allowed
    assert verify_request_origin(None) is True
    assert verify_request_origin("") is True

    # Local origins
    assert verify_request_origin("http://127.0.0.1:8013") is True
    assert verify_request_origin("http://localhost:8013") is True
    assert verify_request_origin("null") is True

    # Malicious web origins
    assert verify_request_origin("http://malicious-website.com") is False
    assert verify_request_origin("https://evil.org") is False


def test_register_allowed_port():
    register_allowed_port(9099)
    assert verify_request_host("127.0.0.1:9099") is True
    assert verify_request_origin("http://127.0.0.1:9099") is True


def test_client_token_discovery_skips_permission_denied(monkeypatch, tmp_path):
    client_dir = str(Path(__file__).resolve().parent.parent / "client")
    if client_dir not in sys.path:
        sys.path.insert(0, client_dir)
    from api_client import TuxCutApiClient

    home_dir = tmp_path / "home"
    tux_dir = home_dir / ".tuxcut"
    tux_dir.mkdir(parents=True)
    token_file = tux_dir / "auth_token"
    token_file.write_text("fallback_secret_token_1234567890abcdef1234567890\n", encoding="utf-8")

    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.delenv("TUXCUT_AUTH_TOKEN", raising=False)

    orig_exists = Path.exists

    def fake_exists(self):
        if str(self).startswith("/run/tuxcut") or str(self).startswith("/var/run/tuxcut"):
            raise PermissionError(13, "Permission denied", str(self))
        return orig_exists(self)

    monkeypatch.setattr(Path, "exists", fake_exists)
    client = TuxCutApiClient()
    assert client.token == "fallback_secret_token_1234567890abcdef1234567890"
