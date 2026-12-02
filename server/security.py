"""
Security and Authorization Module for TuxCut.
Provides cryptographic token authentication, strict input validation,
host-header verification (DNS rebinding prevention), and safe process execution.
"""

import os
import re
import hmac
import secrets
import logging
from pathlib import Path
import subprocess as sp
import ipaddress
from typing import Optional, List, Dict, Any
import netifaces

logger = logging.getLogger("tuxcut-security")

# Regular expressions for strict validation
IP_REGEX = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
MAC_REGEX = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
IFACE_REGEX = re.compile(r"^[a-zA-Z0-9_\-\.]{1,16}$")

ALLOWED_HOSTS = {
    "127.0.0.1:8013",
    "localhost:8013",
    "127.0.0.1",
    "localhost",
}

ALLOWED_ORIGINS = {
    "null",
    "http://127.0.0.1:8013",
    "http://localhost:8013",
}


def register_allowed_port(port: int) -> None:
    """Register a custom localhost port for Host and Origin validation."""
    ALLOWED_HOSTS.add(f"127.0.0.1:{port}")
    ALLOWED_HOSTS.add(f"localhost:{port}")
    ALLOWED_ORIGINS.add(f"http://127.0.0.1:{port}")
    ALLOWED_ORIGINS.add(f"http://localhost:{port}")

DEFAULT_TOKEN_DIRS = [
    Path("/run/tuxcut"),
    Path("/var/run/tuxcut"),
    Path(os.path.expanduser("~/.tuxcut")),
]


def is_valid_ip(ip: Any) -> bool:
    """Validate that the given value is a valid IPv4 address."""
    if not isinstance(ip, str) or not IP_REGEX.match(ip.strip()):
        return False
    try:
        addr = ipaddress.IPv4Address(ip.strip())
        return not (addr.is_multicast or addr.is_unspecified)
    except ValueError:
        return False


def is_valid_mac(mac: Any) -> bool:
    """Validate that the given value is a standard MAC address (EUI-48)."""
    if not isinstance(mac, str):
        return False
    return bool(MAC_REGEX.match(mac.strip()))


def is_valid_iface(iface: Any, check_system: bool = True, allow_loopback: bool = False) -> bool:
    """
    Validate network interface name format and ensure it exists in system interfaces.
    """
    if not isinstance(iface, str) or not IFACE_REGEX.match(iface.strip()):
        return False
    clean_iface = iface.strip()
    if clean_iface == "lo" and not allow_loopback:
        return False
    if check_system:
        try:
            available = netifaces.interfaces()
            return clean_iface in available
        except Exception as e:
            logger.warning("Could not query netifaces interfaces: %s", e)
            return True
    return True


def is_valid_cidr(cidr: Any) -> bool:
    """Validate that the given string is a valid IPv4 network CIDR (e.g. 192.168.1.0/24)."""
    if not isinstance(cidr, str) or "/" not in cidr:
        return False
    try:
        ipaddress.IPv4Network(cidr.strip(), strict=False)
        return True
    except ValueError:
        return False


def get_token_path(custom_path: Optional[str] = None) -> Path:
    """Determine the most appropriate path for the auth token file."""
    if custom_path:
        return Path(custom_path)

    # If running as root, prefer /run/tuxcut
    if os.geteuid() == 0:
        run_dir = Path("/run/tuxcut")
        try:
            run_dir.mkdir(parents=True, exist_ok=True)
            run_dir.chmod(0o755)
            return run_dir / "auth_token"
        except Exception:
            pass

    # User directory fallback
    user_dir = Path(os.path.expanduser("~/.tuxcut"))
    user_dir.mkdir(parents=True, exist_ok=True)
    try:
        user_dir.chmod(0o700)
    except Exception:
        pass
    return user_dir / "auth_token"


def get_or_create_auth_token(token_path: Optional[str] = None, group_name: str = "tuxcut") -> str:
    """
    Read or generate a 32-byte (64 hex characters) cryptographic secret token.
    Enforces 0600 (or 0640 root:<group_name> for default system run dir) permissions.
    """
    # Check environment variable first
    env_token = os.environ.get("TUXCUT_AUTH_TOKEN")
    if env_token and len(env_token.strip()) >= 32:
        return env_token.strip()

    # If a raw token string (not a file path) was passed explicitly
    if token_path and "/" not in token_path and "\\" not in token_path and not Path(token_path).exists() and len(token_path.strip()) >= 32:
        return token_path.strip()

    target_path = get_token_path(token_path)
    if target_path.exists():
        try:
            token = target_path.read_text(encoding="utf-8").strip()
            if len(token) >= 32:
                _apply_system_token_group(target_path, token_path, group_name)
                return token
        except Exception as e:
            logger.warning("Failed to read existing token from %s: %s", target_path, e)

    # Generate a new random token
    new_token = secrets.token_hex(32)
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        # Write with strict permissions
        fd = os.open(target_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with open(fd, "w", encoding="utf-8") as f:
            f.write(new_token + "\n")
        logger.info("Generated new auth token at %s", target_path)
        _apply_system_token_group(target_path, token_path, group_name)

        # If running as root and an SUDO_USER exists, also mirror to user home
        sudo_user = os.environ.get("SUDO_USER")
        if os.geteuid() == 0 and sudo_user:
            try:
                import pwd
                pw = pwd.getpwnam(sudo_user)
                user_home = Path(pw.pw_dir) / ".tuxcut"
                user_home.mkdir(parents=True, exist_ok=True)
                user_token_file = user_home / "auth_token"
                user_fd = os.open(user_token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with open(user_fd, "w", encoding="utf-8") as f:
                    f.write(new_token + "\n")
                os.chown(user_home, pw.pw_uid, pw.pw_gid)
                os.chown(user_token_file, pw.pw_uid, pw.pw_gid)
            except Exception as e:
                logger.warning("Could not sync auth token to user home for %s: %s", sudo_user, e)

    except Exception as e:
        logger.error("Failed to write auth token to %s: %s", target_path, e)

    return new_token


def _apply_system_token_group(target_path: Path, explicit_custom_path: Optional[str], group_name: str) -> None:
    """
    When running as root with the default /run/tuxcut/auth_token path and the
    dedicated system group exists, grant read-only group access (0640 root:<group>)
    so unprivileged local GUI/CLI users in that group can authenticate to systemd tuxcutd.
    """
    if explicit_custom_path is not None or os.geteuid() != 0:
        return
    if target_path.parent != Path("/run/tuxcut"):
        return
    try:
        import grp
        gr = grp.getgrnam(group_name)
        os.chown(target_path.parent, 0, gr.gr_gid)
        os.chmod(target_path.parent, 0o750)
        os.chown(target_path, 0, gr.gr_gid)
        os.chmod(target_path, 0o640)
    except KeyError:
        pass
    except Exception as e:
        logger.debug("Could not apply group '%s' to %s: %s", group_name, target_path, e)


def read_client_auth_token() -> Optional[str]:
    """
    Client-side token discovery: searches standard locations for the daemon's auth token.
    """
    # 1. Environment variable
    env_token = os.environ.get("TUXCUT_AUTH_TOKEN")
    if env_token:
        return env_token.strip()

    # 2. Candidate paths
    candidate_paths = [
        Path("/run/tuxcut/auth_token"),
        Path("/var/run/tuxcut/auth_token"),
        Path(os.path.expanduser("~/.tuxcut/auth_token")),
    ]

    for p in candidate_paths:
        try:
            if p.exists():
                token = p.read_text(encoding="utf-8").strip()
                if token:
                    return token
        except Exception:
            continue

    return None


def verify_auth_token(provided_token: Optional[str], expected_token: str) -> bool:
    """
    Constant-time comparison to prevent timing attacks.
    """
    if not provided_token or not expected_token:
        return False
    return hmac.compare_digest(provided_token.strip(), expected_token.strip())


def verify_request_host(host_header: Optional[str], custom_allowed: Optional[List[str]] = None) -> bool:
    """
    Verify that the HTTP Host header corresponds to localhost to prevent DNS rebinding.
    """
    if not host_header:
        return False
    allowed = set(ALLOWED_HOSTS)
    if custom_allowed:
        allowed.update(custom_allowed)
    return host_header.strip().lower() in allowed


def verify_request_origin(origin_header: Optional[str]) -> bool:
    """
    Verify browser Origin header. Block foreign web origins to protect against CSRF.
    """
    if not origin_header:
        # Non-browser requests (e.g. desktop client) omit Origin, which is permitted
        return True
    origin = origin_header.strip().lower()
    # Only allow localhost/null origins
    return origin in ALLOWED_ORIGINS


def safe_subprocess_run(cmd_args: List[str], timeout: int = 5, check: bool = False, **kwargs) -> sp.CompletedProcess:
    """
    Safely execute a subprocess command using argument list with timeouts.
    Never uses shell=True.
    """
    if not isinstance(cmd_args, (list, tuple)) or not all(isinstance(a, str) for a in cmd_args):
        raise ValueError("Command arguments must be a list or tuple of strings")
    return sp.run(cmd_args, timeout=timeout, check=check, text=True, capture_output=True, **kwargs)
