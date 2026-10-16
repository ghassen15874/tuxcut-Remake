"""
TuxCut Command-Line Client (CLI).
Provides complete access to all TuxCut features (scanning, cut/resume, bandwidth shaping,
protection, MAC randomization, and recovery) in headless, terminal, or SSH environments.
"""

import sys
import os
import argparse
import json
from pathlib import Path

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from api_client import TuxCutApiClient


def print_hosts_table(hosts):
    if not hosts:
        print("[*] No active hosts discovered on the network.")
        return

    print("=" * 80)
    print(f"{'#':<3} | {'IP Address':<16} | {'MAC Address':<18} | {'Hostname':<22} | {'Status'}")
    print("-" * 80)
    for i, h in enumerate(hosts, 1):
        ip = h.get("ip", "")
        mac = h.get("mac", "")
        host = h.get("hostname", "") or "-"
        status = h.get("status", "online")
        print(f"{i:<3} | {ip:<16} | {mac:<18} | {host:<22} | {status}")
    print("=" * 80)


def interactive_menu(client: TuxCutApiClient):
    while True:
        print("\n" + "=" * 50)
        print("           TuxCut 6.1 — Interactive CLI")
        print("=" * 50)
        print(" [1] Scan LAN / List Live Hosts")
        print(" [2] Cut Host Connection (ARP Spoof Blackhole)")
        print(" [3] Resume Host Connection")
        print(" [4] Enable Scoped ARP Protection Mode")
        print(" [5] Disable ARP Protection Mode")
        print(" [6] Bandwidth Shaping / Traffic Control")
        print(" [7] Randomize Interface MAC Address")
        print(" [8] System State Diagnostics & Recovery")
        print(" [0] Exit")
        print("=" * 50)

        choice = input("Select an option [0-8]: ").strip()
        if choice == "0":
            print("Exiting TuxCut CLI.")
            break

        elif choice == "1":
            print("[*] Deriving local network and scanning...")
            gw_res = client.get_gateway()
            gw = gw_res.get("gw", {})
            target = gw.get("network_cidr") or gw.get("ip")
            if not target:
                print("[-] Could not determine gateway or local network.")
                continue
            scan_res = client.scan_network(target)
            result = scan_res.get("result", {})
            if result.get("status") == "success":
                print_hosts_table(result.get("hosts", []))
            else:
                print(f"[-] Scan error: {result.get('msg')}")

        elif choice == "2":
            ip = input("Enter target IP to cut: ").strip()
            mac = input("Enter target MAC (or leave blank to auto-resolve): ").strip()
            if not mac:
                # Find in scan
                gw = client.get_gateway().get("gw", {})
                target = gw.get("network_cidr") or gw.get("ip")
                scan_res = client.scan_network(target)
                hosts = scan_res.get("result", {}).get("hosts", [])
                match = next((h for h in hosts if h["ip"] == ip), None)
                if match:
                    mac = match["mac"]
                    print(f"[*] Auto-resolved MAC for {ip}: {mac}")
                else:
                    print(f"[-] Could not resolve MAC for {ip}. Please provide it manually.")
                    continue

            res = client.cut_victim({"ip": ip, "mac": mac, "hostname": ""})
            if res.get("status") == "success":
                print(f"[+] Successfully cut connection for {ip}")
            else:
                print(f"[-] Failed: {res.get('msg')}")

        elif choice == "3":
            ip = input("Enter target IP to resume: ").strip()
            res = client.resume_victim({"ip": ip})
            if res.get("status") == "success":
                print(f"[+] Successfully resumed connection for {ip}")
            else:
                print(f"[-] Failed: {res.get('msg')}")

        elif choice == "4":
            gw = client.get_gateway().get("gw", {})
            if not gw.get("ip") or not gw.get("mac"):
                print("[-] Gateway IP/MAC not detected.")
                continue
            res = client.enable_protection(gw["ip"], gw["mac"])
            print(f"[*] Result: {res.get('msg')}")

        elif choice == "5":
            res = client.disable_protection()
            print(f"[*] Result: {res.get('msg', 'Protection Disabled')}")

        elif choice == "6":
            gw = client.get_gateway().get("gw", {})
            iface = input(f"Enter interface [{gw.get('iface', 'eth0')}]: ").strip() or gw.get("iface", "eth0")
            print("Select Action:")
            print("  [1] Apply Preset Profile")
            print("  [2] Custom Download/Upload Limits")
            print("  [3] Clear / Remove Shaping")
            print("  [4] Preview / Dry Run")
            act = input("Action [1-4]: ").strip()

            if act == "1":
                print("  [a] Light (20 Mbps Down / 5 Mbps Up)")
                print("  [b] Balanced (5 Mbps Down / 1 Mbps Up)")
                print("  [c] Heavy (1 Mbps Down / 256 kbps Up)")
                p = input("Profile [a/b/c]: ").strip().lower()
                rates = {"a": (20000, 5000), "b": (5000, 1000), "c": (1000, 256)}.get(p, (5000, 1000))
                res = client.apply_traffic_shaping(iface, rates[0], rates[1])
                print(f"[*] Result: {res}")

            elif act == "2":
                dl = int(input("Download limit in kbps (e.g. 5000): ").strip())
                ul = int(input("Upload limit in kbps (e.g. 1000): ").strip())
                res = client.apply_traffic_shaping(iface, dl, ul)
                print(f"[*] Result: {res}")

            elif act == "3":
                res = client.clear_traffic_shaping(iface)
                print(f"[*] Result: {res}")

            elif act == "4":
                dl = int(input("Download limit in kbps: ").strip())
                ul = int(input("Upload limit in kbps: ").strip())
                res = client.apply_traffic_shaping(iface, dl, ul, dry_run=True)
                print("Command Sequence:")
                for c in res.get("commands", []):
                    print(f"  $ {c}")

        elif choice == "7":
            gw = client.get_gateway().get("gw", {})
            iface = input(f"Enter interface [{gw.get('iface', 'eth0')}]: ").strip() or gw.get("iface", "eth0")
            res = client.change_mac(iface)
            print(f"[*] Result: {res}")

        elif choice == "8":
            print("Diagnostics:")
            diag = client.get_diagnostics()
            print(json.dumps(diag, indent=2))
            rec = input("Do you want to run emergency network state recovery? [y/N]: ").strip().lower()
            if rec == "y":
                rep = client.recover_state()
                print(json.dumps(rep, indent=2))


def main():
    parser = argparse.ArgumentParser(description="TuxCut CLI Client")
    parser.add_argument("--scan", action="store_true", help="Scan local network and display live hosts")
    parser.add_argument("--cut", type=str, metavar="IP", help="Cut LAN connection for target IP")
    parser.add_argument("--resume", type=str, metavar="IP", help="Resume LAN connection for target IP")
    parser.add_argument("--protect", action="store_true", help="Enable scoped ARP protection")
    parser.add_argument("--unprotect", action="store_true", help="Disable ARP protection")
    parser.add_argument("--status", action="store_true", help="Query daemon status")
    parser.add_argument("--recover", action="store_true", help="Trigger emergency state recovery")
    args = parser.parse_args()

    client = TuxCutApiClient()
    if not client.is_server_running():
        print("[-] TuxCut daemon is not running.")
        print("    Start it with: sudo python3 server/tuxcutd.py")
        sys.exit(1)

    if args.status:
        print(json.dumps(client.get_status(), indent=2))
        sys.exit(0)

    if args.recover:
        print(json.dumps(client.recover_state(), indent=2))
        sys.exit(0)

    if args.protect:
        gw = client.get_gateway().get("gw", {})
        print(client.enable_protection(gw.get("ip"), gw.get("mac")))
        sys.exit(0)

    if args.unprotect:
        print(client.disable_protection())
        sys.exit(0)

    if args.cut:
        # resolve MAC
        gw = client.get_gateway().get("gw", {})
        scan_res = client.scan_network(gw.get("network_cidr") or gw.get("ip"))
        hosts = scan_res.get("result", {}).get("hosts", [])
        match = next((h for h in hosts if h["ip"] == args.cut), None)
        mac = match["mac"] if match else ""
        print(client.cut_victim({"ip": args.cut, "mac": mac, "hostname": ""}))
        sys.exit(0)

    if args.resume:
        print(client.resume_victim({"ip": args.resume}))
        sys.exit(0)

    if args.scan:
        gw = client.get_gateway().get("gw", {})
        scan_res = client.scan_network(gw.get("network_cidr") or gw.get("ip"))
        print_hosts_table(scan_res.get("result", {}).get("hosts", []))
        sys.exit(0)

    # If no flags passed, launch interactive menu
    interactive_menu(client)


if __name__ == "__main__":
    main()
