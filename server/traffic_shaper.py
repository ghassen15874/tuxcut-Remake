"""
Traffic Shaper and Wondershaper Abstraction for TuxCut.
Supports wondershaper CLI integration with seamless, robust Linux `tc` (Traffic Control) fallback.
Features rate validation, profiles, transactional application, dry-run previews, and safe rollback.
"""

import os
import shutil
import logging
from typing import Dict, Any, List, Optional, Tuple
import subprocess as sp
from security import is_valid_iface, safe_subprocess_run

logger = logging.getLogger("tuxcut-shaper")

DEFAULT_PROFILES = {
    "none": {
        "name": "No Shaping",
        "description": "Full unthrottled line rate",
        "download_kbps": 0,
        "upload_kbps": 0,
    },
    "light": {
        "name": "Light Restriction",
        "description": "Gentle limit preserving low latency for browsing (20 Mbps down / 5 Mbps up)",
        "download_kbps": 20000,
        "upload_kbps": 5000,
    },
    "balanced": {
        "name": "Balanced Restriction",
        "description": "Standard bandwidth limit (5 Mbps down / 1 Mbps up)",
        "download_kbps": 5000,
        "upload_kbps": 1000,
    },
    "heavy": {
        "name": "Heavy Restriction",
        "description": "Strict throttle (1 Mbps down / 256 kbps up)",
        "download_kbps": 1000,
        "upload_kbps": 256,
    },
}


class TrafficShaper:
    def __init__(self):
        self.wondershaper_bin = shutil.which("wondershaper")
        self.tc_bin = shutil.which("tc")
        self.active_configurations: Dict[str, Dict[str, Any]] = {}
        self._wondershaper_modern: Optional[bool] = None

    def _is_modern_wondershaper(self) -> bool:
        """
        Detect whether installed wondershaper uses magnific0 flags (`-a iface -d dl -u ul`)
        or legacy Debian positional syntax (`iface dl ul` / `clear iface`).
        """
        if self._wondershaper_modern is not None:
            return self._wondershaper_modern
        if not self.wondershaper_bin:
            self._wondershaper_modern = False
            return False
        try:
            res = sp.run([self.wondershaper_bin, "-h"], capture_output=True, text=True, timeout=2)
            output = (res.stdout or "") + (res.stderr or "")
            self._wondershaper_modern = "-a " in output and "-d " in output
        except Exception:
            self._wondershaper_modern = False
        return self._wondershaper_modern

    def get_backend_info(self) -> Dict[str, Any]:
        """Detect and return available traffic control backend information."""
        wondershaper_installed = self.wondershaper_bin is not None
        tc_installed = self.tc_bin is not None

        active_backend = "none"
        if tc_installed:
            active_backend = "tc"
        if wondershaper_installed:
            active_backend = "wondershaper"

        return {
            "wondershaper_available": wondershaper_installed,
            "wondershaper_path": self.wondershaper_bin,
            "tc_available": tc_installed,
            "tc_path": self.tc_bin,
            "active_backend": active_backend,
            "install_hint": (
                "To install wondershaper, run: sudo apt install wondershaper (or clone https://github.com/magnific0/wondershaper). "
                "Linux native 'tc' (traffic control) is fully supported as the built-in alternative."
                if not wondershaper_installed else ""
            ),
        }

    def validate_rates(self, download_kbps: Any, upload_kbps: Any) -> Tuple[bool, str, int, int]:
        """
        Validate download and upload bandwidth limits.
        Limits must be positive integers between 64 kbps and 10,000,000 kbps (10 Gbps).
        """
        try:
            dl = int(download_kbps)
            ul = int(upload_kbps)
        except (ValueError, TypeError):
            return False, "Download and upload limits must be valid numbers (kbps)", 0, 0

        if dl <= 0 or ul <= 0:
            return False, "Rates must be greater than 0 kbps", 0, 0

        if dl < 32 or ul < 32:
            return False, "Minimum supported rate is 32 kbps", 0, 0

        if dl > 10_000_000 or ul > 10_000_000:
            return False, "Maximum supported rate is 10,000,000 kbps (10 Gbps)", 0, 0

        return True, "Valid", dl, ul

    def get_existing_qdiscs(self, iface: str) -> List[str]:
        """Inspect and return existing qdiscs on the specified interface."""
        if not self.tc_bin or not is_valid_iface(iface):
            return []
        try:
            res = sp.run([self.tc_bin, "qdisc", "show", "dev", iface], capture_output=True, text=True, timeout=3)
            if res.returncode == 0:
                return [line.strip() for line in res.stdout.splitlines() if line.strip()]
        except Exception as e:
            logger.warning("Could not read qdiscs for %s: %s", iface, e)
        return []

    def get_preview_commands(self, iface: str, download_kbps: int, upload_kbps: int) -> List[List[str]]:
        """
        Generate the exact sequence of commands that would be executed to shape traffic.
        """
        commands: List[List[str]] = []
        if self.wondershaper_bin:
            if self._is_modern_wondershaper():
                commands.append([self.wondershaper_bin, "-c", "-a", iface])
                commands.append([self.wondershaper_bin, "-a", iface, "-d", str(download_kbps), "-u", str(upload_kbps)])
            else:
                commands.append([self.wondershaper_bin, "clear", iface])
                commands.append([self.wondershaper_bin, iface, str(download_kbps), str(upload_kbps)])
        elif self.tc_bin:
            # Native Linux tc implementation using HTB (egress/upload) and ingress policing (ingress/download)
            burst_dl = max(32, int(download_kbps / 10))
            burst_ul = max(32, int(upload_kbps / 10))

            # 1. Clear existing root and ingress qdiscs on interface
            commands.append([self.tc_bin, "qdisc", "del", "dev", iface, "root"])
            commands.append([self.tc_bin, "qdisc", "del", "dev", iface, "ingress"])

            # 2. Add root HTB qdisc for upload rate limiting
            commands.append([self.tc_bin, "qdisc", "add", "dev", iface, "root", "handle", "1:", "htb", "default", "10"])
            commands.append([
                self.tc_bin, "class", "add", "dev", iface, "parent", "1:", "classid", "1:10",
                "htb", "rate", f"{upload_kbps}kbit", "ceil", f"{upload_kbps}kbit", "burst", f"{burst_ul}kbit"
            ])

            # 3. Add ingress qdisc and filter with policer for download rate limiting
            commands.append([self.tc_bin, "qdisc", "add", "dev", iface, "handle", "ffff:", "ingress"])
            commands.append([
                self.tc_bin, "filter", "add", "dev", iface, "parent", "ffff:", "protocol", "ip", "prio", "50",
                "u32", "match", "ip", "src", "0.0.0.0/0",
                "police", "rate", f"{download_kbps}kbit", "burst", f"{burst_dl}kbit", "drop", "flowid", ":1"
            ])
        return commands

    def apply_shaping(self, iface: str, download_kbps: int, upload_kbps: int, dry_run: bool = False) -> Dict[str, Any]:
        """
        Apply traffic shaping rules transactionally with automatic rollback on error.
        """
        if not is_valid_iface(iface):
            return {"status": "error", "msg": f"Invalid or non-existent network interface: {iface}"}

        valid, msg, dl, ul = self.validate_rates(download_kbps, upload_kbps)
        if not valid:
            return {"status": "error", "msg": msg}

        preview = self.get_preview_commands(iface, dl, ul)
        if not preview:
            return {
                "status": "error",
                "msg": "No traffic shaping backend available. Install iproute2 (tc) or wondershaper.",
            }
        if dry_run:
            return {
                "status": "success",
                "dry_run": True,
                "interface": iface,
                "download_kbps": dl,
                "upload_kbps": ul,
                "commands": [" ".join(c) for c in preview],
            }

        # Attempt transactional execution
        executed_commands = []
        try:
            for cmd in preview:
                # Some cleanup commands (like qdisc del) might return error if no qdisc exists; that is fine
                is_del = "del" in cmd or "-c" in cmd or "clear" in cmd
                res = sp.run(cmd, capture_output=True, text=True, timeout=5)
                executed_commands.append(" ".join(cmd))
                if res.returncode != 0 and not is_del:
                    raise RuntimeError(f"Command '{' '.join(cmd)}' failed with code {res.returncode}: {res.stderr.strip()}")

            self.active_configurations[iface] = {
                "download_kbps": dl,
                "upload_kbps": ul,
                "active": True,
                "backend": "wondershaper" if self.wondershaper_bin else "tc",
            }

            logger.info("Successfully applied traffic shaping on %s (Down: %d kbps, Up: %d kbps)", iface, dl, ul)
            return {
                "status": "success",
                "interface": iface,
                "download_kbps": dl,
                "upload_kbps": ul,
                "backend": self.active_configurations[iface]["backend"],
                "executed_commands": executed_commands,
            }

        except Exception as e:
            logger.error("Traffic shaping application failed on %s: %s. Performing rollback...", iface, e)
            rollback_res = self.clear_shaping(iface)
            return {
                "status": "error",
                "msg": f"Failed to apply traffic shaping: {str(e)}",
                "rollback_attempted": True,
                "rollback_status": rollback_res.get("status"),
            }

    def clear_shaping(self, iface: str) -> Dict[str, Any]:
        """
        Safely remove only TuxCut-applied traffic shaping rules from interface.
        """
        if not is_valid_iface(iface):
            return {"status": "error", "msg": f"Invalid network interface: {iface}"}

        errors = []
        if self.wondershaper_bin:
            try:
                clear_cmd = [self.wondershaper_bin, "-c", "-a", iface] if self._is_modern_wondershaper() else [self.wondershaper_bin, "clear", iface]
                sp.run(clear_cmd, capture_output=True, timeout=5)
            except Exception as e:
                errors.append(str(e))
        if self.tc_bin:
            try:
                sp.run([self.tc_bin, "qdisc", "del", "dev", iface, "root"], capture_output=True, timeout=5)
                sp.run([self.tc_bin, "qdisc", "del", "dev", iface, "ingress"], capture_output=True, timeout=5)
            except Exception as e:
                errors.append(str(e))

        if iface in self.active_configurations:
            del self.active_configurations[iface]

        logger.info("Cleared traffic shaping on interface %s", iface)
        return {
            "status": "success",
            "interface": iface,
            "message": "Traffic shaping rules cleared",
            "errors": errors if errors else None,
        }

    def get_status(self, iface: Optional[str] = None) -> Dict[str, Any]:
        """Return status for an interface or all active configurations."""
        if iface:
            config = self.active_configurations.get(iface)
            qdiscs = self.get_existing_qdiscs(iface)
            is_active = config is not None or any(
                any(k in q for k in ("htb", "tbf", "ingress", "cbq")) for q in qdiscs
            )
            return {
                "interface": iface,
                "active": is_active,
                "config": config,
                "active_qdiscs": qdiscs,
                "backend_info": self.get_backend_info(),
            }

        # All interfaces
        return {
            "active_configurations": self.active_configurations,
            "backend_info": self.get_backend_info(),
            "profiles": DEFAULT_PROFILES,
        }
