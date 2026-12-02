# TuxCut 6.1 (Upgraded Edition)

A robust, modernized Linux utility for local network protection, device inventory discovery, bandwidth management, and safe ARP administration.

---

## Key Features

- **Scoped ARP Protection**: Protects your Linux workstation against ARP spoofing and Man-In-The-Middle (MITM) attacks using dedicated, isolated `arptables` chains without wiping or interfering with unrelated system firewall rules.
- **Dynamic LAN Discovery**: Discovers live hosts across arbitrary subnet masks (e.g. `/16`, `/20`, `/24`, `/28`) with safe bounds, gateway discovery, and hostname resolution.
- **Connection Management (Cut / Resume)**: Selectively isolate rogue devices on your LAN by rerouting traffic and safely un-spoofing them upon resumption.
- **Bandwidth Management & Traffic Shaping**: Throttle upload/download speeds using `wondershaper` or native Linux Traffic Control (`tc`) with transactional rollbacks, dry-run previews, and preset profiles (`No Shaping`, `Light`, `Balanced`, `Heavy`, `Custom`).
- **Hardware & Identity Customization**: Randomize MAC addresses via `iproute2` with automatic hardware address preservation and reversion.
- **Cryptographic Security & Privilege Separation**: The backend runs as a scoped daemon with strict cryptographic token authentication (`X-TuxCut-Token`), Host-header verification to prevent DNS-rebinding attacks, and browser-origin protections.
- **Network State Restoration & Emergency Recovery**: Persists all application-owned changes and provides safe, idempotent system recovery (`--recover`).

---

## Architecture Overview

```
 ┌──────────────────────────────────────────────┐
 │          GUI Client (Unprivileged)           │
 │      client/tuxcut.py & main_frame.py        │
 │       (wxPython UI + Bandwidth Dialog)       │
 └──────────────────────┬───────────────────────┘
                        │ HTTP REST + X-TuxCut-Token
                        ▼
 ┌──────────────────────────────────────────────┐
 │           Daemon Backend (Root)              │
 │      server/tuxcutd.py & state_manager       │
 │   (Bottle + Scapy + tc/wondershaper + sysctl)│
 └──────────────────────────────────────────────┘
```

---

## CLI & Diagnostics Commands

The daemon provides built-in diagnostics and recovery options:

```bash
# Verify system dependencies, tools, and permissions
sudo python3 server/tuxcutd.py --check

# Inspect currently managed network state (victims, rules, qdiscs)
sudo python3 server/tuxcutd.py --status

# Emergency recovery: Undo all TuxCut-applied firewall rules,
# re-enable IP forwarding, restore original MAC addresses, and un-spoof victims
sudo python3 server/tuxcutd.py --recover
```

---

## Installation & Running from Source

### Prerequisites

```bash
# Debian / Ubuntu / Kali
sudo apt update
sudo apt install -y python3 python3-pip arptables iproute2 dnsutils
# Optional for GUI client:
sudo apt install -y python3-wxgtk4.0
```

### Building & Installing the `.deb` Package (Auto-Run on Any Debian/Ubuntu/Kali PC)

Build a portable `.deb` package that automatically installs dependencies, configures the `tuxcut` group for unprivileged GUI/CLI access, enables `tuxcutd.service` on boot, and starts the daemon immediately:

```bash
# 1. Build the .deb package
./build.sh

# 2. Install on any Debian, Ubuntu, or Kali PC
sudo apt install ./tuxcut_6.1.0_all.deb
```

After installation:
- The `tuxcutd` service is **enabled and running automatically** (`systemctl status tuxcutd`).
- Launch the desktop GUI (with automatic CLI fallback if headless) from your application menu or by running `tuxcut`.
- Launch the interactive CLI directly with `tuxcut-cli` (or `tuxcut --cli`).

---

### Setup Virtual Environment (Development)

```bash
# 1. Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Start the daemon with root privileges
sudo venv/bin/python3 server/tuxcutd.py

# 4. In a regular user terminal, launch the GUI
venv/bin/python3 client/tuxcut.py
```

### Running Systemd Service

```bash
sudo cp server/tuxcutd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tuxcutd.service
```

---

## Automated Test Suite

A complete test suite is included in `tests/`:

```bash
python3 -m pytest tests/ -v
```