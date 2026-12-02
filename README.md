# ScanNET

A fast, cross-platform Python local network scanner that discovers devices on your LAN and reports detailed information for each host.

## Features

- **Auto-detects** active local IPv4 subnets and default gateway (`psutil` + OS routing table).
- **Multi-method host discovery**: concurrent ICMP ping sweep, OS ARP table parsing (catches ICMP-silent hosts), and SSDP/UPnP multicast discovery.
- **Rich device details**:
  - IP & MAC address (tags `[You]` and `[GW]`)
  - Hardware vendor (built-in OUI database + optional `macvendors.com` lookup)
  - Hostname via reverse DNS, NetBIOS (UDP 137), and SSDP server info
  - Ping latency (ms)
  - Open TCP ports, service names, and lightweight banners
  - Inferred device type (Router, Windows PC, Apple Device, Printer, NAS, IoT, etc.)
- **Multiple outputs**: Colorized `rich` terminal table (with plain-text fallback) and file export via `-o/--output` (`.json`, `.csv`, `.txt`) or `--json` / `--csv`.
- **Periodic monitoring (`--watch`)**: Re-scans every `Ns` / `Nm` / `Nh` and alerts visually (and with an audible beep / optional `--alert-log`) whenever a new device joins or an existing device disappears.

## Usage

```bash
# Auto-detect subnet and run full scan
python scan_net.py

# List available network interfaces
python scan_net.py --list-interfaces

# Scan a specific interface or subnet
python scan_net.py -i "Wi-Fi"
python scan_net.py -s 192.168.1.0/24

# Fast discovery without port scanning
python scan_net.py --ports none

# Export results to a file (.txt, .json, or .csv)
python scan_net.py -o report.txt
python scan_net.py -p 22,80,443,3389,8080 --json devices.json --csv devices.csv

# Periodic scan every 30 seconds or 5 minutes with alerts for new/missing devices
python scan_net.py --watch 30s
python scan_net.py --watch 5m --alert-log alerts.log -o latest_scan.json

# Offline mode (no external MAC vendor API calls)
python scan_net.py --no-vendor-api
```
