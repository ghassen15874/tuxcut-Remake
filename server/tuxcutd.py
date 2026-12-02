#!/usr/bin/env python3
"""
TuxCut Daemon (tuxcutd) - Upgraded Edition.
Provides a hardened, secure local REST API for network discovery, ARP defense,
connection management, traffic shaping, and deterministic state restoration.
"""

import sys
import os
import json
import time
import signal
import atexit
import argparse
import threading
import logging
from typing import List, Dict, Any, Optional

from bottle import Bottle, route, run, request, response, abort

try:
    from setproctitle import setproctitle
    setproctitle("tuxcut-server")
except ImportError:
    pass

from security import (
    get_or_create_auth_token, verify_auth_token,
    verify_request_host, verify_request_origin,
    register_allowed_port,
    is_valid_ip, is_valid_mac, is_valid_iface, is_valid_cidr,
    safe_subprocess_run
)
from state_manager import NetworkStateManager, CHAIN_NAME
from traffic_shaper import TrafficShaper
from scheduler import PeriodicTaskWorker
from network_discovery import (
    get_default_gateway, scan_network, get_interface_network,
    get_kernel_arp_cache, list_network_interfaces
)
from utils import logger, get_my, generate_mac, arp_spoof, arp_unspoof, disable_ip_forward, enable_ip_forward

app = Bottle()
state_mgr = NetworkStateManager()
traffic_shaper = TrafficShaper()

victims: List[Dict[str, Any]] = []
victims_lock = threading.Lock()
AUTH_TOKEN: str = ""
SERVER_START_TIME = time.time()


def attack_victims() -> None:
    """Periodic task executed every second to poison victim and gateway ARP caches."""
    with victims_lock:
        if not victims:
            return
        targets = [dict(v) for v in victims]

    # Ensure IP forward is disabled while attacking
    disable_ip_forward()
    for victim in targets:
        try:
            arp_spoof(victim)
        except Exception as e:
            logger.error("Error spoofing victim %s: %s", victim.get("ip"), e)


DAEMON_ACTIVE = False
scheduler = PeriodicTaskWorker(interval_seconds=1.0, task_func=attack_victims, name="arp-spoof-worker")


def on_server_exit() -> None:
    """Deterministic, idempotent shutdown handler."""
    global DAEMON_ACTIVE
    if not DAEMON_ACTIVE:
        return
    DAEMON_ACTIVE = False
    logger.info("TuxCut daemon shutting down...")
    scheduler.stop(timeout=2.0)

    # Copy and clear victims
    with victims_lock:
        targets = list(victims)
        victims.clear()

    # Restore victims immediately
    for victim in targets:
        try:
            arp_unspoof(victim)
        except Exception as e:
            logger.error("Error un-spoofing victim on exit %s: %s", victim.get("ip"), e)

    # Restore all application-owned system state
    try:
        state_mgr.restore_all()
    except Exception as e:
        logger.error("Error during state restoration: %s", e)

    logger.info("TuxCut daemon stopped cleanly.")


atexit.register(on_server_exit)


def handle_signal(sig, frame):
    logger.info("Received termination signal %s", sig)
    on_server_exit()
    sys.exit(0)


signal.signal(signal.SIGTERM, handle_signal)
signal.signal(signal.SIGINT, handle_signal)


# --- Security Verification Hook ---

def check_authorization() -> None:
    """
    Enforce security checks on sensitive routes:
    1. Host header verification (DNS rebinding attack prevention).
    2. Origin header verification (CSRF prevention).
    3. Cryptographic token authorization (X-TuxCut-Token header or Bearer token).
    """
    # 1. Host header validation
    host = request.headers.get("Host")
    if not verify_request_host(host):
        abort(403, "Forbidden: Invalid Host header")

    # 2. Origin validation
    origin = request.headers.get("Origin")
    if not verify_request_origin(origin):
        abort(403, "Forbidden: Invalid request origin")

    # 3. Token validation
    token = request.headers.get("X-TuxCut-Token")
    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()

    if not verify_auth_token(token, AUTH_TOKEN):
        abort(401, "Unauthorized: Valid X-TuxCut-Token required")


# --- API Routes ---

@app.route("/status")
def server_status():
    """Unauthenticated health & diagnostics probe."""
    response.headers["Content-Type"] = "application/json"
    with victims_lock:
        active_count = len(victims)
    return json.dumps({
        "status": "success",
        "version": "6.1-upgraded",
        "uptime_seconds": int(time.time() - SERVER_START_TIME),
        "scheduler_running": scheduler.is_running,
        "active_victims_count": active_count,
        "protection_active": state_mgr.state.get("protection_active", False),
        "traffic_shaper_backend": traffic_shaper.get_backend_info()["active_backend"],
    })


def get_json_body() -> Dict[str, Any]:
    """Safely parse JSON request body without raising unhandled exceptions."""
    try:
        data = request.json
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


@app.route("/interfaces")
def api_list_interfaces():
    check_authorization()
    response.headers["Content-Type"] = "application/json"
    return json.dumps({"status": "success", "interfaces": list_network_interfaces()})


@app.route("/victims")
def api_list_victims():
    check_authorization()
    response.headers["Content-Type"] = "application/json"
    with victims_lock:
        current = [dict(v) for v in victims]
    return json.dumps({"status": "success", "victims": current})


@app.route("/gw")
def api_get_gw():
    check_authorization()
    response.headers["Content-Type"] = "application/json"
    gw = get_default_gateway()
    if gw and gw.get("ip"):
        return json.dumps({"status": "success", "gw": gw})
    return json.dumps({"status": "error", "msg": "Default gateway not detected"})


@app.route("/my/<iface>")
def api_get_my(iface):
    check_authorization()
    response.headers["Content-Type"] = "application/json"
    if not is_valid_iface(iface):
        return json.dumps({"status": "error", "msg": f"Invalid or unknown interface: {iface}"})
    my = get_my(iface)
    return json.dumps({"status": "success", "my": my})


@app.route("/scan/<target:path>")
def api_scan(target):
    """
    Scan subnet. Accepts either an IP (from which CIDR is dynamically computed)
    or an explicit CIDR (e.g. 192.168.1.0/24 or 10.0.0.0/20).
    """
    check_authorization()
    response.headers["Content-Type"] = "application/json"

    target_cidr = target.strip()
    if is_valid_ip(target_cidr):
        # Auto-detect network from default gateway or interface
        gw = get_default_gateway()
        if gw.get("iface"):
            net = get_interface_network(gw["iface"])
            if net:
                target_cidr = str(net)
            else:
                target_cidr = f"{target_cidr}/24"
        else:
            target_cidr = f"{target_cidr}/24"

    scan_res = scan_network(target_cidr)
    return json.dumps({"result": scan_res})


@app.route("/protect", method="POST")
def api_enable_protection():
    check_authorization()
    response.headers["Content-Type"] = "application/json"

    # Support form-encoded or JSON payload
    data = get_json_body() or request.forms
    gw_ip = data.get("ip")
    gw_mac = data.get("mac")
    gw_iface = data.get("iface") or get_default_gateway().get("iface")

    if not is_valid_ip(gw_ip) or not is_valid_mac(gw_mac):
        return json.dumps({"status": "error", "msg": "Invalid gateway IP or MAC address"})

    try:
        # Create isolated chain TUXCUT_FILTER to prevent wiping user rules
        safe_subprocess_run(["arptables", "-N", CHAIN_NAME])
        safe_subprocess_run(["arptables", "-F", CHAIN_NAME])

        # Add rules to custom chain
        safe_subprocess_run(["arptables", "-A", CHAIN_NAME, "-s", gw_ip, "--source-mac", gw_mac, "-j", "ACCEPT"], check=True)
        safe_subprocess_run(["arptables", "-A", CHAIN_NAME, "-d", gw_ip, "--destination-mac", gw_mac, "-j", "ACCEPT"], check=True)
        safe_subprocess_run(["arptables", "-A", CHAIN_NAME, "-j", "DROP"], check=True)

        # Hook custom chain into INPUT and OUTPUT (idempotent)
        for chain in ("INPUT", "OUTPUT"):
            for _ in range(10):
                r = safe_subprocess_run(["arptables", "-D", chain, "-j", CHAIN_NAME])
                if r.returncode != 0:
                    break
        safe_subprocess_run(["arptables", "-I", "INPUT", "1", "-j", CHAIN_NAME], check=True)
        safe_subprocess_run(["arptables", "-I", "OUTPUT", "1", "-j", CHAIN_NAME], check=True)

        # Static ARP entry via iproute2 (preferred) or arp fallback
        neigh_ok = False
        if gw_iface and is_valid_iface(gw_iface):
            res = safe_subprocess_run(["ip", "neigh", "replace", gw_ip, "lladdr", gw_mac, "dev", gw_iface, "nud", "permanent"])
            neigh_ok = res.returncode == 0
        if not neigh_ok:
            safe_subprocess_run(["arp", "-s", gw_ip, gw_mac], check=True)

        state_mgr.record_protection_enabled(gw_ip, gw_mac, gw_iface=gw_iface)
        logger.info("Scoped ARP protection enabled for gateway %s (%s)", gw_ip, gw_mac)
        return json.dumps({"status": "success", "msg": "Scoped ARP Protection Enabled"})

    except Exception as e:
        logger.error("Failed enabling ARP protection: %s", e, exc_info=True)
        state_mgr.restore_arptables()
        return json.dumps({"status": "error", "msg": f"Failed enabling protection: {str(e)}"})


@app.route("/unprotect")
def api_disable_protection():
    check_authorization()
    response.headers["Content-Type"] = "application/json"
    res = state_mgr.restore_arptables()
    return json.dumps(res)


@app.route("/cut", method="POST")
def api_add_victim():
    check_authorization()
    response.headers["Content-Type"] = "application/json"

    victim = get_json_body()
    if not victim or not is_valid_ip(victim.get("ip")) or not is_valid_mac(victim.get("mac")):
        return json.dumps({"status": "error", "msg": "Invalid victim specification"})

    # Prevent cutting this workstation's own IP address
    gw = get_default_gateway()
    if gw.get("iface"):
        my_info = get_my(gw["iface"])
        if my_info.get("ip") == victim.get("ip"):
            return json.dumps({"status": "error", "msg": "Refusing to cut this workstation's own IP address"})

    state_mgr.record_original_ip_forward()
    state_mgr.add_victim(victim)

    with victims_lock:
        if not any(v.get("ip") == victim["ip"] for v in victims):
            victims.append(victim)

    logger.info("Victim added to cut list: %s", victim.get("ip"))
    return json.dumps({"status": "success", "msg": f"Victim {victim.get('ip')} cut"})


@app.route("/resume", method="POST")
def api_resume_victim():
    check_authorization()
    response.headers["Content-Type"] = "application/json"

    victim = get_json_body()
    if not victim or not is_valid_ip(victim.get("ip")):
        return json.dumps({"status": "error", "msg": "Invalid victim specification"})

    ip = victim.get("ip")
    stored_victim = None
    with victims_lock:
        for v in victims:
            if v.get("ip") == ip:
                stored_victim = dict(v)
                break
        victims[:] = [v for v in victims if v.get("ip") != ip]
        remaining = len(victims)

    if not stored_victim:
        for v in state_mgr.state.get("active_victims", []):
            if v.get("ip") == ip:
                stored_victim = dict(v)
                break

    unspoof_target = dict(victim)
    if not is_valid_mac(unspoof_target.get("mac")):
        if stored_victim and is_valid_mac(stored_victim.get("mac")):
            unspoof_target["mac"] = stored_victim["mac"]
        else:
            arp_mac = get_kernel_arp_cache().get(ip)
            if arp_mac:
                unspoof_target["mac"] = arp_mac

    state_mgr.remove_victim(ip)
    arp_unspoof(unspoof_target)

    # If no more victims, restore original IP forwarding
    if remaining == 0:
        state_mgr.restore_ip_forward()

    logger.info("Victim resumed: %s", ip)
    return json.dumps({"status": "success", "msg": f"Victim {ip} resumed"})


@app.route("/change-mac/<iface>")
def api_change_mac(iface):
    check_authorization()
    response.headers["Content-Type"] = "application/json"

    if not is_valid_iface(iface):
        return json.dumps({"result": {"status": "failed", "msg": "Invalid interface"}})

    my_info = get_my(iface)
    if my_info.get("mac"):
        state_mgr.record_original_mac(iface, my_info["mac"])

    new_mac = generate_mac()
    try:
        res = safe_subprocess_run(["ip", "link", "set", "dev", iface, "down"])
        if res.returncode == 0:
            safe_subprocess_run(["ip", "link", "set", "dev", iface, "address", new_mac], check=True)
            safe_subprocess_run(["ip", "link", "set", "dev", iface, "up"], check=True)
        else:
            safe_subprocess_run(["ifconfig", iface, "down"], check=True)
            safe_subprocess_run(["ifconfig", iface, "hw", "ether", new_mac], check=True)
            safe_subprocess_run(["ifconfig", iface, "up"], check=True)

        logger.info("MAC address on %s changed to %s", iface, new_mac)
        return json.dumps({"result": {"status": "success", "mac": new_mac}})
    except Exception as e:
        logger.error("Failed changing MAC on %s: %s", iface, e)
        return json.dumps({"result": {"status": "failed", "msg": str(e)}})


@app.route("/revert-mac/<iface>", method="POST")
def api_revert_mac(iface):
    check_authorization()
    response.headers["Content-Type"] = "application/json"
    res = state_mgr.restore_mac_addresses()
    return json.dumps({"status": "success", "result": res})


# --- Bandwidth Management Endpoints ---

@app.route("/traffic-shape/status")
@app.route("/traffic-shape/status/<iface>")
def api_traffic_status(iface=None):
    check_authorization()
    response.headers["Content-Type"] = "application/json"
    status_data = traffic_shaper.get_status(iface)
    return json.dumps({"status": "success", "data": status_data})


@app.route("/traffic-shape/apply", method="POST")
def api_traffic_apply():
    check_authorization()
    response.headers["Content-Type"] = "application/json"

    payload = get_json_body()
    iface = payload.get("interface")
    dl = payload.get("download_kbps")
    ul = payload.get("upload_kbps")
    dry_run = bool(payload.get("dry_run", False))

    res = traffic_shaper.apply_shaping(iface, dl, ul, dry_run=dry_run)
    if res.get("status") == "success" and not dry_run:
        state_mgr.record_traffic_shaping(iface)
    return json.dumps(res)


@app.route("/traffic-shape/clear", method="POST")
def api_traffic_clear():
    check_authorization()
    response.headers["Content-Type"] = "application/json"

    payload = get_json_body()
    iface = payload.get("interface")
    res = traffic_shaper.clear_shaping(iface)
    if res.get("status") == "success":
        state_mgr.remove_traffic_shaping(iface)
    return json.dumps(res)


# --- System Recovery & Diagnostics Endpoints ---

@app.route("/state/diagnostics")
def api_diagnostics():
    check_authorization()
    response.headers["Content-Type"] = "application/json"
    return json.dumps({"status": "success", "diagnostics": state_mgr.get_diagnostics()})


@app.route("/state/recover", method="POST")
def api_recover():
    check_authorization()
    response.headers["Content-Type"] = "application/json"
    report = state_mgr.restore_all()
    with victims_lock:
        victims.clear()
    return json.dumps({"status": "success", "recovery_report": report})


# --- CLI Entry Point & Utilities ---

def parse_args():
    parser = argparse.ArgumentParser(description="TuxCut Daemon (tuxcutd)")
    parser.add_argument("--port", type=int, default=8013, help="Port to bind (default: 8013)")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Host interface (default: 127.0.0.1)")
    parser.add_argument("--token", type=str, default=None, help="Custom auth token or path to token file")
    parser.add_argument("--status", action="store_true", help="Print running daemon / state diagnostics and exit")
    parser.add_argument("--recover", action="store_true", help="Idempotently restore all system settings and exit")
    parser.add_argument("--check", action="store_true", help="Run system environment and dependency checks and exit")
    parser.add_argument("--version", action="version", version="tuxcutd 6.1-upgraded")
    return parser.parse_args()


def run_diagnostics_check() -> int:
    print("=" * 60)
    print("TuxCut System & Dependency Diagnostics Check")
    print("=" * 60)
    euid = os.geteuid()
    print(f"[*] Privilege: {'root (UID 0)' if euid == 0 else f'Non-root (UID {euid}) - Note: daemon requires root for raw sockets & firewall'}")

    tools = ["ip", "arptables", "tc", "wondershaper", "arp", "nslookup"]
    for t in tools:
        path = safe_subprocess_run(["which", t])
        found = path.stdout.strip() if path.returncode == 0 else "Not found"
        print(f"[*] Tool '{t}': {found}")

    shaper_info = traffic_shaper.get_backend_info()
    print(f"[*] Traffic shaping backend: {shaper_info['active_backend']}")
    if shaper_info["install_hint"]:
        print(f"    Notice: {shaper_info['install_hint']}")

    print("\n[*] Managed Network State:")
    diag = state_mgr.get_diagnostics()
    print(json.dumps(diag, indent=2))
    return 0


def main():
    global AUTH_TOKEN, DAEMON_ACTIVE
    args = parse_args()

    if args.check:
        sys.exit(run_diagnostics_check())

    if args.recover:
        print("[*] Performing full system recovery of TuxCut-owned settings...")
        report = state_mgr.restore_all()
        print(json.dumps(report, indent=2))
        print("[*] Recovery complete.")
        sys.exit(0)

    if args.status:
        print(json.dumps(state_mgr.get_diagnostics(), indent=2))
        sys.exit(0)

    # Clean up stale state left behind by an unclean crash before starting fresh
    if state_mgr.has_dirty_state():
        logger.warning("Detected stale TuxCut state from previous unclean shutdown; recovering...")
        state_mgr.restore_all()

    register_allowed_port(args.port)
    AUTH_TOKEN = get_or_create_auth_token(args.token)
    logger.info("TuxCut daemon starting on %s:%d", args.host, args.port)

    DAEMON_ACTIVE = True
    # Start periodic ARP spoof worker
    scheduler.start()

    run(app, host=args.host, port=args.port, quiet=True)


if __name__ == "__main__":
    main()
