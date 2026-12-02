"""
TuxCut API Client.
Thread-safe client for communicating with tuxcutd daemon using token authentication,
proper timeouts, error handling, and status detection.
"""

import sys
import os
from pathlib import Path
from typing import Dict, Any, Optional
from urllib.parse import urlparse
import requests
import logging

logger = logging.getLogger("tuxcut-client-api")


class TuxCutApiClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8013", token: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        parsed = urlparse(self.base_url)
        self._host_header = parsed.netloc or "127.0.0.1:8013"
        self.token = token or self._discover_token()
        self.session = requests.Session()

    def _discover_token(self) -> str:
        """Search standard candidate locations for the daemon auth token."""
        env_token = os.environ.get("TUXCUT_AUTH_TOKEN")
        if env_token:
            return env_token.strip()

        candidates = [
            Path("/run/tuxcut/auth_token"),
            Path("/var/run/tuxcut/auth_token"),
            Path(os.path.expanduser("~/.tuxcut/auth_token")),
        ]
        for p in candidates:
            try:
                if p.exists():
                    tok = p.read_text(encoding="utf-8").strip()
                    if tok:
                        return tok
            except Exception:
                continue
        return ""

    def _get_headers(self) -> Dict[str, str]:
        headers = {"Host": self._host_header}
        if not self.token:
            self.token = self._discover_token()
        if self.token:
            headers["X-TuxCut-Token"] = self.token
        return headers

    def _parse_response(self, res: requests.Response) -> Dict[str, Any]:
        """Safely parse daemon JSON responses and translate HTTP auth/protocol errors."""
        try:
            data = res.json()
            if isinstance(data, dict):
                return data
        except Exception:
            pass

        if res.status_code == 401:
            return {
                "status": "error",
                "http_status": 401,
                "msg": (
                    "Unauthorized: missing or unreadable daemon auth token. "
                    "Ensure your user is in the 'tuxcut' group (re-login after install) or run with sudo."
                ),
            }
        if res.status_code == 403:
            return {
                "status": "error",
                "http_status": 403,
                "msg": f"Forbidden (HTTP 403): {res.text.strip()}",
            }
        return {
            "status": "error",
            "http_status": res.status_code,
            "msg": res.text.strip() or f"Unexpected HTTP {res.status_code} response",
        }

    def is_server_running(self) -> bool:
        """Check if daemon is reachable."""
        try:
            res = self.session.get(f"{self.base_url}/status", headers={"Host": self._host_header}, timeout=2)
            return res.status_code == 200 and self._parse_response(res).get("status") == "success"
        except Exception:
            return False

    def get_status(self) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/status", headers={"Host": self._host_header}, timeout=3)
        return self._parse_response(res)

    def get_gateway(self) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/gw", headers=self._get_headers(), timeout=4)
        return self._parse_response(res)

    def list_interfaces(self) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/interfaces", headers=self._get_headers(), timeout=3)
        return self._parse_response(res)

    def list_victims(self) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/victims", headers=self._get_headers(), timeout=3)
        return self._parse_response(res)

    def get_my_interface(self, iface: str) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/my/{iface}", headers=self._get_headers(), timeout=3)
        return self._parse_response(res)

    def scan_network(self, target: str) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/scan/{target}", headers=self._get_headers(), timeout=25)
        return self._parse_response(res)

    def enable_protection(self, gw_ip: str, gw_mac: str, iface: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"ip": gw_ip, "mac": gw_mac}
        if iface:
            payload["iface"] = iface
        res = self.session.post(
            f"{self.base_url}/protect",
            json=payload,
            headers=self._get_headers(),
            timeout=5
        )
        return self._parse_response(res)

    def disable_protection(self) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/unprotect", headers=self._get_headers(), timeout=5)
        return self._parse_response(res)

    def cut_victim(self, victim: Dict[str, Any]) -> Dict[str, Any]:
        res = self.session.post(f"{self.base_url}/cut", json=victim, headers=self._get_headers(), timeout=5)
        return self._parse_response(res)

    def resume_victim(self, victim: Dict[str, Any]) -> Dict[str, Any]:
        res = self.session.post(f"{self.base_url}/resume", json=victim, headers=self._get_headers(), timeout=5)
        return self._parse_response(res)

    def change_mac(self, iface: str) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/change-mac/{iface}", headers=self._get_headers(), timeout=10)
        return self._parse_response(res)

    def revert_mac(self, iface: str) -> Dict[str, Any]:
        res = self.session.post(f"{self.base_url}/revert-mac/{iface}", headers=self._get_headers(), timeout=5)
        return self._parse_response(res)

    def get_traffic_status(self, iface: Optional[str] = None) -> Dict[str, Any]:
        url = f"{self.base_url}/traffic-shape/status/{iface}" if iface else f"{self.base_url}/traffic-shape/status"
        res = self.session.get(url, headers=self._get_headers(), timeout=4)
        return self._parse_response(res)

    def apply_traffic_shaping(self, iface: str, dl_kbps: int, ul_kbps: int, dry_run: bool = False) -> Dict[str, Any]:
        res = self.session.post(
            f"{self.base_url}/traffic-shape/apply",
            json={"interface": iface, "download_kbps": dl_kbps, "upload_kbps": ul_kbps, "dry_run": dry_run},
            headers=self._get_headers(),
            timeout=8
        )
        return self._parse_response(res)

    def clear_traffic_shaping(self, iface: str) -> Dict[str, Any]:
        res = self.session.post(
            f"{self.base_url}/traffic-shape/clear",
            json={"interface": iface},
            headers=self._get_headers(),
            timeout=5
        )
        return self._parse_response(res)

    def recover_state(self) -> Dict[str, Any]:
        res = self.session.post(f"{self.base_url}/state/recover", headers=self._get_headers(), timeout=10)
        return self._parse_response(res)

    def get_diagnostics(self) -> Dict[str, Any]:
        res = self.session.get(f"{self.base_url}/state/diagnostics", headers=self._get_headers(), timeout=4)
        return self._parse_response(res)
