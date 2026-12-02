"""
Network Discovery and Inventory Module for TuxCut.
Dynamically derives network subnets and prefixes from interface netmasks (supporting non-/24 LANs),
safely queries default gateways, bounds scan ranges, and builds enriched device inventories.
"""

import os
import time
import socket
import logging
import datetime as dt
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, List, Optional
import netifaces
from scapy.all import arping, sr, ARP

from security import is_valid_ip, is_valid_mac, is_valid_iface, is_valid_cidr, safe_subprocess_run

logger = logging.getLogger("tuxcut-discovery")

# Maximum number of host addresses we allow scanning in a single pass to prevent network disruption
MAX_SCAN_HOSTS = 1024


def get_interface_network(iface: str) -> Optional[ipaddress.IPv4Network]:
    """
    Derive the accurate IPv4 network object and CIDR from the interface's IP and netmask.
    Correctly handles /8, /16, /20, /24, /28, etc.
    """
    if not is_valid_iface(iface):
        return None
    try:
        addrs = netifaces.ifaddresses(iface)
        if netifaces.AF_INET in addrs and addrs[netifaces.AF_INET]:
            inet_info = addrs[netifaces.AF_INET][0]
            ip_str = inet_info.get("addr")
            netmask_str = inet_info.get("netmask")
            if ip_str and netmask_str:
                return ipaddress.IPv4Network(f"{ip_str}/{netmask_str}", strict=False)
    except Exception as e:
        logger.warning("Could not calculate network for interface %s: %s", iface, e)
    return None


def get_kernel_arp_cache() -> Dict[str, str]:
    """
    Read kernel ARP table from /proc/net/arp or `ip neigh` as an instant, passive source.
    """
    cache = {}
    arp_file = "/proc/net/arp"
    if os.path.exists(arp_file):
        try:
            with open(arp_file, "r", encoding="utf-8") as f:
                lines = f.readlines()
                # Skip header
                for line in lines[1:]:
                    parts = line.split()
                    if len(parts) >= 4:
                        ip = parts[0]
                        mac = parts[3]
                        if is_valid_ip(ip) and is_valid_mac(mac) and mac != "00:00:00:00:00:00":
                            cache[ip] = mac
        except Exception as e:
            logger.debug("Failed reading /proc/net/arp: %s", e)

    if not cache:
        try:
            res = safe_subprocess_run(["ip", "-4", "neigh", "show"], timeout=2)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    parts = line.split()
                    if "lladdr" in parts:
                        ip = parts[0]
                        idx = parts.index("lladdr")
                        if idx + 1 < len(parts):
                            mac = parts[idx + 1]
                            if is_valid_ip(ip) and is_valid_mac(mac) and mac != "00:00:00:00:00:00":
                                cache[ip] = mac
        except Exception as e:
            logger.debug("Failed reading `ip neigh`: %s", e)

    return cache


def resolve_hostname(ip: str, timeout_sec: float = 1.0) -> str:
    """
    Resolve IP to hostname using socket.gethostbyaddr without mutating global socket timeout.
    """
    if not is_valid_ip(ip):
        return ""
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(socket.gethostbyaddr, ip)
            host, _, _ = fut.result(timeout=timeout_sec)
            return host
    except Exception:
        return ""


def resolve_hostnames_batch(ips: List[str], timeout_sec: float = 1.0) -> Dict[str, str]:
    """Resolve multiple IPs to hostnames concurrently without blocking the scan."""
    if not ips:
        return {}
    results: Dict[str, str] = {}
    workers = min(16, len(ips))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {ip: pool.submit(socket.gethostbyaddr, ip) for ip in ips if is_valid_ip(ip)}
        deadline = time.monotonic() + max(0.5, timeout_sec * 2)
        for ip, fut in future_map.items():
            remaining = max(0.05, deadline - time.monotonic())
            try:
                host, _, _ = fut.result(timeout=remaining)
                results[ip] = host
            except Exception:
                results[ip] = ""
    return results


def list_network_interfaces() -> List[Dict[str, Any]]:
    """List non-loopback network interfaces with IPv4, MAC, and CIDR details."""
    interfaces = []
    for iface in netifaces.interfaces():
        if not is_valid_iface(iface, check_system=False, allow_loopback=False):
            continue
        try:
            addrs = netifaces.ifaddresses(iface)
            inet_list = addrs.get(netifaces.AF_INET, [])
            link_list = addrs.get(netifaces.AF_LINK, [])
            ip_addr = inet_list[0].get("addr", "") if inet_list else ""
            mac_addr = link_list[0].get("addr", "") if link_list else ""
            net = get_interface_network(iface)
            interfaces.append({
                "iface": iface,
                "ip": ip_addr,
                "mac": mac_addr,
                "network_cidr": str(net) if net else "",
            })
        except Exception:
            continue
    return interfaces


def find_interface_for_network(network: ipaddress.IPv4Network) -> Optional[str]:
    """Find the local interface whose subnet overlaps the target network."""
    for iface in netifaces.interfaces():
        net = get_interface_network(iface)
        if net and net.overlaps(network):
            return iface
    return None


def get_default_gateway() -> Dict[str, Any]:
    """
    Reliably discover default gateway IP, MAC address, hostname, and associated interface.
    Uses host's real IP for ARP queries and falls back to kernel ARP cache if needed.
    """
    gw_info = {
        "ip": "",
        "mac": "",
        "hostname": "",
        "iface": "",
        "network_cidr": "",
    }

    try:
        gateways = netifaces.gateways()
        if "default" in gateways and netifaces.AF_INET in gateways["default"]:
            default_entry = gateways["default"][netifaces.AF_INET]
            gw_ip = default_entry[0]
            gw_iface = default_entry[1]

            gw_info["ip"] = gw_ip
            gw_info["iface"] = gw_iface

            # Derive network CIDR
            net = get_interface_network(gw_iface)
            if net:
                gw_info["network_cidr"] = str(net)

            # 1. Check kernel ARP cache
            arp_cache = get_kernel_arp_cache()
            if gw_ip in arp_cache:
                gw_info["mac"] = arp_cache[gw_ip]

            # 2. If not found in cache, send active ARP request
            if not gw_info["mac"]:
                my_addrs = netifaces.ifaddresses(gw_iface).get(netifaces.AF_INET, [{}])[0]
                my_ip = my_addrs.get("addr", "0.0.0.0")

                try:
                    # Query router using our real IP (routers reject 8.8.8.8)
                    ans, _ = sr(ARP(op=ARP.who_has, psrc=my_ip, pdst=gw_ip), iface=gw_iface, timeout=2, verbose=False)
                    for sent, received in ans:
                        if received.psrc == gw_ip and is_valid_mac(received.hwsrc):
                            gw_info["mac"] = received.hwsrc
                            break
                except Exception as e:
                    logger.warning("Active ARP request to gateway %s failed: %s", gw_ip, e)

            # Resolve gateway hostname
            gw_info["hostname"] = resolve_hostname(gw_ip, timeout_sec=1.5)
            logger.info("Gateway discovered: IP=%s, MAC=%s, Iface=%s", gw_info["ip"], gw_info["mac"], gw_info["iface"])

    except Exception as e:
        logger.error("Failed to query default gateway: %s", e, exc_info=True)

    return gw_info


def scan_network(target_cidr: str, timeout: int = 2, iface: Optional[str] = None) -> Dict[str, Any]:
    """
    Scan the specified CIDR network using ARP without exceeding bounded limits.
    Returns an inventory of discovered hosts with timestamps and metadata.
    """
    if not is_valid_cidr(target_cidr):
        return {"status": "error", "msg": f"Invalid CIDR network specification: {target_cidr}"}

    network = ipaddress.IPv4Network(target_cidr, strict=False)
    if network.num_addresses > MAX_SCAN_HOSTS:
        return {
            "status": "error",
            "msg": f"Network {target_cidr} contains {network.num_addresses} addresses, exceeding safety limit of {MAX_SCAN_HOSTS}. Please specify a smaller subnet (e.g. /24 or /25).",
        }

    scan_iface = iface or find_interface_for_network(network)
    logger.info("Starting ARP scan on %s (iface=%s, total hosts: %d)", target_cidr, scan_iface or "default", network.num_addresses)
    hosts: List[Dict[str, Any]] = []
    seen_ips = set()
    scan_timestamp = dt.datetime.now(dt.timezone.utc).isoformat()

    try:
        arping_kwargs: Dict[str, Any] = {"verbose": False, "timeout": timeout}
        if scan_iface:
            arping_kwargs["iface"] = scan_iface
        ans, unans = arping(str(network), **arping_kwargs)
        discovered_pairs = []
        for _, received in ans:
            ip = received.psrc
            mac = received.hwsrc
            if ip not in seen_ips and is_valid_ip(ip) and is_valid_mac(mac):
                seen_ips.add(ip)
                discovered_pairs.append((ip, mac))

        hostnames = resolve_hostnames_batch([ip for ip, _ in discovered_pairs], timeout_sec=0.8)
        for ip, mac in discovered_pairs:
            hosts.append({
                "ip": ip,
                "mac": mac,
                "hostname": hostnames.get(ip, ""),
                "status": "online",
                "confidence": "high",
                "last_seen": scan_timestamp,
            })

        # Sort hosts naturally by IP address
        hosts.sort(key=lambda h: ipaddress.IPv4Address(h["ip"]))

        logger.info("Scan completed for %s: found %d active hosts", target_cidr, len(hosts))
        return {
            "status": "success",
            "network": str(network),
            "hosts_count": len(hosts),
            "scan_time": scan_timestamp,
            "hosts": hosts,
        }

    except Exception as e:
        err_msg = str(e)
        if "Operation not permitted" in err_msg or "Permission denied" in err_msg or isinstance(e, PermissionError):
            logger.warning("Raw ARP socket not permitted (daemon running as non-root). Falling back to kernel ARP cache.")
            arp_cache = get_kernel_arp_cache()
            matched_ips = []
            for ip, mac in arp_cache.items():
                try:
                    if ipaddress.IPv4Address(ip) in network and ip not in seen_ips:
                        seen_ips.add(ip)
                        matched_ips.append((ip, mac))
                except ValueError:
                    continue

            hostnames = resolve_hostnames_batch([ip for ip, _ in matched_ips], timeout_sec=0.8)
            for ip, mac in matched_ips:
                hosts.append({
                    "ip": ip,
                    "mac": mac,
                    "hostname": hostnames.get(ip, ""),
                    "status": "online",
                    "confidence": "medium (kernel cache)",
                    "last_seen": scan_timestamp,
                })

            hosts.sort(key=lambda h: ipaddress.IPv4Address(h["ip"]))
            if hosts:
                return {
                    "status": "success",
                    "network": str(network),
                    "hosts_count": len(hosts),
                    "scan_time": scan_timestamp,
                    "hosts": hosts,
                    "notice": "Active raw ARP scan requires root (sudo python3 server/tuxcutd.py). Showing hosts from kernel ARP cache."
                }
            return {
                "status": "error",
                "msg": "Active ARP packet scanning requires root privileges. Please start the daemon as root: 'sudo systemctl start tuxcutd' or 'sudo python3 server/tuxcutd.py'."
            }

        logger.error("Network scan error on %s: %s", target_cidr, e, exc_info=True)
        return {"status": "error", "msg": f"ARP scan execution failed: {str(e)}"}
