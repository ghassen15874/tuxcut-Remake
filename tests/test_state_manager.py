"""
Unit tests for Network State Manager (snapshotting, persistence, and idempotent restoration).
"""

import sys
import json
from pathlib import Path
import pytest

server_dir = str(Path(__file__).resolve().parent.parent / "server")
if server_dir not in sys.path:
    sys.path.insert(0, server_dir)

from state_manager import NetworkStateManager


def test_state_manager_persistence(tmp_path):
    state_file = tmp_path / "state.json"
    mgr = NetworkStateManager(state_file=state_file)

    # Initial state
    assert mgr.state["protection_active"] is False
    assert mgr.state["active_victims"] == []

    # Record changes
    mgr.record_original_mac("eth0", "00:11:22:33:44:55")
    mgr.record_traffic_shaping("eth0")
    mgr.record_protection_enabled("192.168.1.1", "00:AA:BB:CC:DD:EE")
    mgr.add_victim({"ip": "192.168.1.50", "mac": "11:22:33:44:55:66"})

    assert state_file.exists()

    # Load in new manager instance from disk
    mgr2 = NetworkStateManager(state_file=state_file)
    assert mgr2.state["protection_active"] is True
    assert mgr2.state["protection_gw_ip"] == "192.168.1.1"
    assert mgr2.state["original_macs"].get("eth0") == "00:11:22:33:44:55"
    assert "eth0" in mgr2.state["managed_tc_interfaces"]
    assert len(mgr2.state["active_victims"]) == 1
    assert mgr2.state["active_victims"][0]["ip"] == "192.168.1.50"


def test_state_manager_diagnostics(tmp_path):
    state_file = tmp_path / "diag_state.json"
    mgr = NetworkStateManager(state_file=state_file)

    mgr.add_victim({"ip": "10.0.0.5", "mac": "AA:BB:CC:DD:EE:01"})
    mgr.add_victim({"ip": "10.0.0.6", "mac": "AA:BB:CC:DD:EE:02"})

    diag = mgr.get_diagnostics()
    assert diag["active_victims_count"] == 2
    assert diag["protection_active"] is False

    mgr.remove_victim("10.0.0.5")
    diag2 = mgr.get_diagnostics()
    assert diag2["active_victims_count"] == 1


def test_idempotent_restore_on_empty_state(tmp_path):
    state_file = tmp_path / "empty_state.json"
    mgr = NetworkStateManager(state_file=state_file)

    # Calling restore_all when nothing has been modified should run safely
    report = mgr.restore_all()
    assert report["ip_forward"]["status"] == "skipped"
    assert report["victims"]["status"] == "skipped"
    assert report["arptables"]["status"] == "success"

    # Running it again must be completely safe (idempotent)
    report2 = mgr.restore_all()
    assert report2["ip_forward"]["status"] == "skipped"
    assert mgr.has_dirty_state() is False


def test_dirty_state_detection(tmp_path):
    state_file = tmp_path / "dirty_state.json"
    mgr = NetworkStateManager(state_file=state_file)
    assert mgr.has_dirty_state() is False
    mgr.add_victim({"ip": "192.168.1.99", "mac": "AA:BB:CC:DD:EE:FF"})
    assert mgr.has_dirty_state() is True
