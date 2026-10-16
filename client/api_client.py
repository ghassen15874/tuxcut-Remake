"""
TuxCut API Client.
Thread-safe client for communicating with tuxcutd daemon using token authentication,
proper timeouts, error handling, and status detection.
"""

import sys
import os
from pathlib import Path
from typing import Dict, Any, Optional
import requests
import logging

logger = logging.getLogger("tuxcut-client-api")


class TuxCutApiClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8013", token: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self.token = token or self._discover_token()
        self.session = requests.Session()

    def _discover_token(self) -> str:
        """Search standard candidate locations for the daemon auth token."""
        env_token = os.environ.get("TUXCUT_AUTH_TOKEN")
        if env_token:
            return env_token.strip()

        candidates = [
            Path(os.path.expanduser("~/.tuxcut/auth_token")),
            Path("/run/tuxcut/auth_token"),
            Path("/var/run/tuxcut/auth_token"),
        ]
        for p in candidates:
            if p.exists():
                try:
                    tok = p.read_text(encoding="utf-8").strip()
                    if tok:
                        return tok
                except Exception:
                    pass
        return ""

    def _get_headers(self) -> Dict[str, str]:
        headers = {"Host": "127.0.0.1:8013"}
        if not self.token:
            self.token = self._discover_token()
        if self.token:
            headers["X-TuxCut-Token"] = self.token
        return headers

    def is_server_running(self) -> bool:
        """Check if daemon is reachable."""
        try:
            res = self.session.get(f"{self.base_url}/status", headers={"Host": "127.0.0.1:8013"}, timeout=2)
            return res.status_code == 200 and res.json().get("status") == "success"
        except Exception:
            return False

    def get_status(self) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/status", headers={"Host": "127.0.0.1:8013"}, timeout=3)
        return res.json()

    def get_gateway(self) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/gw", headers=self._get_headers(), timeout=4)
        return res.json()

    def get_my_interface(self, iface: str) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/my/{iface}", headers=self._get_headers(), timeout=3)
        return res.json()

    def scan_network(self, target: str) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/scan/{target}", headers=self._get_headers(), timeout=20)
        return res.json()

    def enable_protection(self, gw_ip: str, gw_mac: str) -> Dict[str, Any]:
        res = self.session.post(
            f"{self.base_url}/protect",
            json={"ip": gw_ip, "mac": gw_mac},
            headers=self._get_headers(),
            timeout=5
        )
        return res.json()

    def disable_protection(self) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/unprotect", headers=self._get_headers(), timeout=5)
        return res.json()

    def cut_victim(self, victim: Dict[str, Any]) -> Dict[str, Any]:
        res = self.session.post(f"{self.base_url}/cut", json=victim, headers=self._get_headers(), timeout=5)
        return res.json()

    def resume_victim(self, victim: Dict[str, Any]) -> Dict[str, Any]:
        res = self.session.post(f"{self.base_url}/resume", json=victim, headers=self._get_headers(), timeout=5)
        return res.json()

    def change_mac(self, iface: str) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/change-mac/{iface}", headers=self._get_headers(), timeout=10)
        return res.json()

    def revert_mac(self, iface: str) -> Dict[str, Any]:
        res = self.session.post(f"{self.base_url}/revert-mac/{iface}", headers=self._get_headers(), timeout=5)
        return res.json()

    def get_traffic_status(self, iface: Optional[str] = None) -> Dict[str, Any]:
        url = f"{self.base_url}/traffic-shape/status/{iface}" if iface else f"{self.base_url}/traffic-shape/status"
        res = self.session.get(url, headers=self._get_headers(), timeout=4)
        return res.json()

    def apply_traffic_shaping(self, iface: str, dl_kbps: int, ul_kbps: int, dry_run: bool = False) -> Dict[str, Any]:
        res = self.session.post(
            f"{self.base_url}/traffic-shape/apply",
            json={"interface": iface, "download_kbps": dl_kbps, "upload_kbps": ul_kbps, "dry_run": dry_run},
            headers=self._get_headers(),
            timeout=8
        )
        return res.json()

    def clear_traffic_shaping(self, iface: str) -> Dict[str, Any]:
        res = self.session.post(
            f"{self.base_url}/traffic-shape/clear",
            json={"interface": iface},
            headers=self._get_headers(),
            timeout=5
        )
        return res.json()

    def recover_state(self) -> Dict[str, Any]:
        res = self.session.post(f"{self.base_url}/state/recover", headers=self._get_headers(), timeout=10)
        return res.json()

    def get_diagnostics(self) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/state/diagnostics", headers=self._get_headers(), timeout=4)
        return res.json()
