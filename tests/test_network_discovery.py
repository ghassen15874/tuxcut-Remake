"""
Unit tests for Network Discovery Module (CIDR derivation, ARP cache parsing, scan bounds).
"""

import sys
import ipaddress
from pathlib import Path
import pytest

server_dir = str(Path(__file__).resolve().parent.parent / "server")
if server_dir not in sys.path:
    sys.path.insert(0, server_dir)

from network_discovery import (
    get_interface_network, get_kernel_arp_cache, scan_network, MAX_SCAN_HOSTS
)


def test_scan_network_bounds_check():
    # Attempting to scan a /8 network (16 million hosts) must be rejected
    res = scan_network("10.0.0.0/8")
    assert res["status"] == "error"
    assert "exceeding safety limit" in res["msg"]

    # Invalid CIDR specification must be rejected
    res2 = scan_network("invalid-cidr")
    assert res2["status"] == "error"
    assert "Invalid CIDR" in res2["msg"]


def test_get_interface_network_derivation(monkeypatch):
    import netifaces

    # Mock netifaces.ifaddresses to test CIDR calculation across various netmasks
    def mock_ifaddresses(iface):
        if iface == "eth0":
            return {
                netifaces.AF_INET: [{"addr": "192.168.1.45", "netmask": "255.255.255.0"}]
            }
        elif iface == "eth1":
            return {
                netifaces.AF_INET: [{"addr": "10.5.20.100", "netmask": "255.255.0.0"}]
            }
        elif iface == "vpn0":
            return {
                netifaces.AF_INET: [{"addr": "172.16.10.5", "netmask": "255.255.255.240"}]
            }
        return {}

    monkeypatch.setattr("network_discovery.netifaces.ifaddresses", mock_ifaddresses)
    monkeypatch.setattr("network_discovery.is_valid_iface", lambda iface: True)

    net0 = get_interface_network("eth0")
    assert str(net0) == "192.168.1.0/24"

    net1 = get_interface_network("eth1")
    assert str(net1) == "10.5.0.0/16"

    net_vpn = get_interface_network("vpn0")
    assert str(net_vpn) == "172.16.10.0/28"
