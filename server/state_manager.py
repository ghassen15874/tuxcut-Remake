"""
Network State Manager for TuxCut.
Tracks system modifications (IP forwarding, firewall chains, MAC addresses, traffic shaping,
active victims) and ensures idempotent, safe restoration of application-owned settings.
"""

import os
import sys
import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional
import subprocess as sp

logger = logging.getLogger("tuxcut-state")

DEFAULT_STATE_PATHS = [
    Path("/run/tuxcut/state.json"),
    Path("/var/run/tuxcut/state.json"),
    Path(os.path.expanduser("~/.tuxcut/state.json")),
]

CHAIN_NAME = "TUXCUT_FILTER"


def get_state_file_path() -> Path:
    if os.geteuid() == 0:
        run_dir = Path("/run/tuxcut")
        try:
            run_dir.mkdir(parents=True, exist_ok=True)
            return run_dir / "state.json"
        except Exception:
            pass
    user_dir = Path(os.path.expanduser("~/.tuxcut"))
    user_dir.mkdir(parents=True, exist_ok=True)
    return user_dir / "state.json"


class NetworkStateManager:
    def __init__(self, state_file: Optional[Path] = None):
        self.state_file = state_file or get_state_file_path()
        self.state: Dict[str, Any] = {
            "original_ip_forward": None,
            "protection_active": False,
            "protection_gw_ip": None,
            "protection_gw_mac": None,
            "protection_gw_iface": None,
            "original_macs": {},         # {iface: original_mac}
            "managed_tc_interfaces": [], # [iface1, iface2]
            "active_victims": [],        # [{'ip': ..., 'mac': ...}]
        }
        self.load_state()

    def has_dirty_state(self) -> bool:
        """Return True if any managed network modifications are currently recorded."""
        return bool(
            self.state.get("original_ip_forward") is not None
            or self.state.get("protection_active")
            or self.state.get("original_macs")
            or self.state.get("managed_tc_interfaces")
            or self.state.get("active_victims")
        )

    def load_state(self) -> None:
        """Load state from disk if present."""
        if self.state_file.exists():
            try:
                data = json.loads(self.state_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self.state.update(data)
            except Exception as e:
                logger.warning("Could not read state file from %s: %s", self.state_file, e)

    def save_state(self) -> None:
        """Persist current state to disk."""
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(json.dumps(self.state, indent=2), encoding="utf-8")
        except Exception as e:
            logger.error("Failed to persist state to %s: %s", self.state_file, e)

    def record_original_ip_forward(self) -> int:
        """Query and record current system IP forwarding value before modifying."""
        if self.state.get("original_ip_forward") is None:
            try:
                res = sp.run(["sysctl", "-n", "net.ipv4.ip_forward"], capture_output=True, text=True, check=True)
                val = int(res.stdout.strip())
                self.state["original_ip_forward"] = val
                self.save_state()
                return val
            except Exception as e:
                logger.warning("Could not query net.ipv4.ip_forward: %s", e)
                self.state["original_ip_forward"] = 0
                self.save_state()
                return 0
        return self.state["original_ip_forward"]

    def record_original_mac(self, iface: str, mac: str) -> None:
        """Record the original hardware address of an interface before changing it."""
        if iface not in self.state["original_macs"]:
            self.state["original_macs"][iface] = mac
            self.save_state()

    def record_traffic_shaping(self, iface: str) -> None:
        """Mark interface as having active TuxCut traffic shaping."""
        if iface not in self.state["managed_tc_interfaces"]:
            self.state["managed_tc_interfaces"].append(iface)
            self.save_state()

    def remove_traffic_shaping(self, iface: str) -> None:
        """Unmark interface from managed traffic shaping."""
        if iface in self.state["managed_tc_interfaces"]:
            self.state["managed_tc_interfaces"].remove(iface)
            self.save_state()

    def record_protection_enabled(self, gw_ip: str, gw_mac: str, gw_iface: Optional[str] = None) -> None:
        """Record active protection settings."""
        self.state["protection_active"] = True
        self.state["protection_gw_ip"] = gw_ip
        self.state["protection_gw_mac"] = gw_mac
        self.state["protection_gw_iface"] = gw_iface
        self.save_state()

    def record_protection_disabled(self) -> None:
        """Record protection disabled."""
        self.state["protection_active"] = False
        self.state["protection_gw_ip"] = None
        self.state["protection_gw_mac"] = None
        self.state["protection_gw_iface"] = None
        self.save_state()

    def add_victim(self, victim: Dict[str, Any]) -> None:
        """Record a newly attacked victim."""
        if not any(v.get("ip") == victim.get("ip") for v in self.state["active_victims"]):
            self.state["active_victims"].append(victim)
            self.save_state()

    def remove_victim(self, ip: str) -> None:
        """Remove a victim from active attacks."""
        self.state["active_victims"] = [v for v in self.state["active_victims"] if v.get("ip") != ip]
        self.save_state()

    # --- Restoration & Recovery Operations ---

    def restore_ip_forward(self) -> Dict[str, Any]:
        """Restore original IP forward setting."""
        orig = self.state.get("original_ip_forward")
        if orig is not None:
            try:
                sp.run(["sysctl", "-w", f"net.ipv4.ip_forward={orig}"], check=True, capture_output=True)
                logger.info("Restored net.ipv4.ip_forward to %d", orig)
                self.state["original_ip_forward"] = None
                self.save_state()
                return {"status": "success", "restored_value": orig}
            except Exception as e:
                logger.error("Failed to restore net.ipv4.ip_forward: %s", e)
                return {"status": "failed", "error": str(e)}
        return {"status": "skipped", "message": "No original value recorded"}

    def restore_arptables(self) -> Dict[str, Any]:
        """
        Safely remove TuxCut's custom arptables rules and chain without affecting
        any pre-existing or external firewall rules on the system.
        """
        actions = []
        try:
            # 1. Remove all jumps to TUXCUT_FILTER from INPUT and OUTPUT
            for chain in ("INPUT", "OUTPUT"):
                for _ in range(10):
                    r = sp.run(["arptables", "-D", chain, "-j", CHAIN_NAME], capture_output=True)
                    if r.returncode != 0:
                        break
            actions.append("Removed jumps to " + CHAIN_NAME)

            # 2. Flush and delete the custom chain
            sp.run(["arptables", "-F", CHAIN_NAME], capture_output=True)
            sp.run(["arptables", "-X", CHAIN_NAME], capture_output=True)
            actions.append("Flushed and deleted chain " + CHAIN_NAME)

            # 3. Clean up static ARP / neighbor entry if gateway was recorded
            gw_ip = self.state.get("protection_gw_ip")
            gw_iface = self.state.get("protection_gw_iface")
            if gw_ip:
                if gw_iface:
                    sp.run(["ip", "neigh", "del", gw_ip, "dev", gw_iface], capture_output=True)
                sp.run(["arp", "-d", gw_ip], capture_output=True)
                actions.append(f"Cleared static ARP entry for {gw_ip}")

            self.record_protection_disabled()
            return {"status": "success", "actions": actions}
        except Exception as e:
            logger.error("Error restoring arptables: %s", e)
            return {"status": "failed", "error": str(e), "actions": actions}

    def restore_mac_addresses(self) -> Dict[str, Any]:
        """Revert any interfaces with spoofed MAC addresses back to original."""
        results = {}
        for iface, orig_mac in list(self.state["original_macs"].items()):
            try:
                # Try ip link first
                res = sp.run(["ip", "link", "set", "dev", iface, "down"], capture_output=True)
                if res.returncode == 0:
                    sp.run(["ip", "link", "set", "dev", iface, "address", orig_mac], check=True, capture_output=True)
                    sp.run(["ip", "link", "set", "dev", iface, "up"], check=True, capture_output=True)
                else:
                    sp.run(["ifconfig", iface, "down"], check=True, capture_output=True)
                    sp.run(["ifconfig", iface, "hw", "ether", orig_mac], check=True, capture_output=True)
                    sp.run(["ifconfig", iface, "up"], check=True, capture_output=True)
                results[iface] = {"status": "success", "reverted_to": orig_mac}
                del self.state["original_macs"][iface]
            except Exception as e:
                logger.error("Failed to restore MAC for %s to %s: %s", iface, orig_mac, e)
                results[iface] = {"status": "failed", "error": str(e)}

        self.save_state()
        return results

    def restore_traffic_shaping(self) -> Dict[str, Any]:
        """Remove TuxCut-applied qdiscs from all managed interfaces."""
        results = {}
        from traffic_shaper import TrafficShaper
        shaper = TrafficShaper()
        for iface in list(self.state["managed_tc_interfaces"]):
            res = shaper.clear_shaping(iface)
            results[iface] = res
            if res.get("status") == "success":
                self.state["managed_tc_interfaces"].remove(iface)

        self.save_state()
        return results

    def restore_victims(self) -> Dict[str, Any]:
        """Send corrective ARP packets to restore any victims currently recorded."""
        victims = list(self.state.get("active_victims", []))
        if not victims:
            return {"status": "skipped", "message": "No active victims"}

        from utils import arp_unspoof
        restored = []
        failed = []
        for v in victims:
            try:
                arp_unspoof(v)
                restored.append(v.get("ip"))
            except Exception as e:
                logger.error("Error un-spoofing victim %s: %s", v.get("ip"), e)
                failed.append(v.get("ip"))

        self.state["active_victims"] = []
        self.save_state()
        return {"status": "success", "restored": restored, "failed": failed}

    def restore_all(self) -> Dict[str, Any]:
        """
        Execute full, idempotent recovery of all system settings managed by TuxCut.
        """
        logger.info("Executing full network state recovery...")
        report = {
            "ip_forward": self.restore_ip_forward(),
            "arptables": self.restore_arptables(),
            "mac_addresses": self.restore_mac_addresses(),
            "traffic_shaping": self.restore_traffic_shaping(),
            "victims": self.restore_victims(),
        }
        # Clean up state file if completely empty
        try:
            if self.state_file.exists():
                self.state_file.unlink(missing_ok=True)
        except Exception:
            pass
        logger.info("Full network state recovery finished.")
        return report

    def get_diagnostics(self) -> Dict[str, Any]:
        """Return diagnostic snapshot of currently managed state."""
        return {
            "state_file": str(self.state_file),
            "original_ip_forward": self.state.get("original_ip_forward"),
            "protection_active": self.state.get("protection_active", False),
            "protection_gw": {
                "ip": self.state.get("protection_gw_ip"),
                "mac": self.state.get("protection_gw_mac"),
            },
            "original_macs": self.state.get("original_macs", {}),
            "managed_tc_interfaces": self.state.get("managed_tc_interfaces", []),
            "active_victims_count": len(self.state.get("active_victims", [])),
            "active_victims": self.state.get("active_victims", []),
        }
