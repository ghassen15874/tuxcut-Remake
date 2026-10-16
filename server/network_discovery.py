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
    return cache


def resolve_hostname(ip: str, timeout_sec: float = 1.0) -> str:
    """
    Resolve IP to hostname using standard socket gethostbyaddr with a strict timeout.
    """
    if not is_valid_ip(ip):
        return ""
    orig_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout_sec)
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        pass
    finally:
        socket.setdefaulttimeout(orig_timeout)

    # Fallback to nslookup
    try:
        res = safe_subprocess_run(["nslookup", ip], timeout=2)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                if "name = " in line:
                    return line.split(" ")[-1].strip(".\n")
    except Exception:
        pass
    return ""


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
                    ans, _ = sr(ARP(op=ARP.who_has, psrc=my_ip, pdst=gw_ip), timeout=2, verbose=False)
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


def scan_network(target_cidr: str, timeout: int = 2) -> Dict[str, Any]:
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

    logger.info("Starting ARP scan on %s (total hosts: %d)", target_cidr, network.num_addresses)
    hosts: List[Dict[str, Any]] = []
    seen_ips = set()
    scan_timestamp = dt.datetime.now(dt.timezone.utc).isoformat()

    try:
        ans, unans = arping(str(network), verbose=False, timeout=timeout)
        for _, received in ans:
            ip = received.psrc
            mac = received.hwsrc
            if ip not in seen_ips and is_valid_ip(ip) and is_valid_mac(mac):
                seen_ips.add(ip)
                hostname = resolve_hostname(ip, timeout_sec=0.5)
                hosts.append({
                    "ip": ip,
                    "mac": mac,
                    "hostname": hostname,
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
            for ip, mac in arp_cache.items():
                try:
                    if ipaddress.IPv4Address(ip) in network and ip not in seen_ips:
                        seen_ips.add(ip)
                        hosts.append({
                            "ip": ip,
                            "mac": mac,
                            "hostname": resolve_hostname(ip, timeout_sec=0.5),
                            "status": "online",
                            "confidence": "medium (kernel cache)",
                            "last_seen": scan_timestamp,
                        })
                except ValueError:
                    continue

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
                "msg": "Active ARP packet scanning requires root privileges. Please start the daemon as root: 'sudo python3 server/tuxcutd.py' (or 'sudo systemctl start tuxcutd')."
            }

        logger.error("Network scan error on %s: %s", target_cidr, e, exc_info=True)
        return {"status": "error", "msg": f"ARP scan execution failed: {str(e)}"}
