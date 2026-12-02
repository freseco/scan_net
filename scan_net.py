#!/usr/bin/env python3
"""
Local Network Scanner (ScanNET)
Discovers devices on the local network and gathers IP, MAC, vendor, hostname,
NetBIOS/SSDP info, open ports, service banners, and inferred device types.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import ipaddress
import json
import platform
import re
import socket
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    import psutil
except ImportError:
    psutil = None

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
    from rich.table import Table
    from rich import box
    HAS_RICH = True
except ImportError:
    HAS_RICH = False


COMMON_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    515: "LPD/Printer",
    548: "AFP",
    554: "RTSP",
    631: "IPP/Printer",
    1433: "MSSQL",
    1883: "MQTT",
    3306: "MySQL",
    3389: "RDP",
    5000: "UPnP/HTTP",
    5001: "Synology/HTTPS",
    5357: "WSDAPI",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    6668: "Tuya/IoT",
    8008: "Chromecast",
    8009: "Chromecast",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8883: "MQTT-TLS",
    9000: "HTTP-Mgmt",
    9100: "JetDirect",
    32400: "Plex",
}

# Built-in OUI prefixes for fast offline vendor identification
BUILTIN_OUI: Dict[str, str] = {
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "00:15:5D": "Microsoft Hyper-V",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    "D8:3A:DD": "Raspberry Pi",
    "2C:CF:67": "Raspberry Pi",
    "18:FE:34": "Espressif (ESP)",
    "24:0A:C4": "Espressif (ESP)",
    "30:AE:A4": "Espressif (ESP)",
    "A4:CF:12": "Espressif (ESP)",
    "CC:50:E3": "Espressif (ESP)",
    "EC:FA:BC": "Espressif (ESP)",
    "00:17:88": "Philips Hue",
    "EC:B5:FA": "Philips Hue",
    "F0:9F:C2": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "18:E8:29": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "24:5A:4C": "Ubiquiti",
    "E4:38:83": "Ubiquiti",
    "00:11:32": "Synology",
    "90:09:D0": "Synology",
    "00:08:9B": "QNAP",
    "24:5E:BE": "QNAP",
    "3C:5A:B4": "Google",
    "54:60:09": "Google",
    "F4:F5:D8": "Google",
    "A4:77:33": "Google",
    "48:D6:D5": "Google",
    "D4:F5:47": "Google",
    "F8:0F:F9": "Google",
    "44:07:0B": "Google",
    "00:1A:11": "Google",
    "B0:C5:54": "D-Link",
    "C8:BE:19": "D-Link",
    "50:C7:BF": "TP-Link",
    "B0:BE:76": "TP-Link",
    "C0:25:E9": "TP-Link",
    "98:DA:C4": "TP-Link",
    "14:EB:B6": "TP-Link",
    "AC:84:C6": "TP-Link",
    "00:18:E7": "TP-Link",
    "E8:DE:27": "TP-Link",
    "1C:3B:F3": "TP-Link",
    "B0:95:75": "TP-Link",
    "04:D4:C4": "ASUS",
    "2C:FD:A1": "ASUS",
    "AC:22:0B": "ASUS",
    "1C:87:2C": "ASUS",
    "F0:2F:74": "ASUS",
    "38:D5:47": "ASUS",
    "00:1E:58": "D-Link",
    "28:10:7B": "D-Link",
    "C4:6E:1F": "TP-Link",
    "00:26:5A": "D-Link",
    "00:14:BF": "Linksys",
    "00:18:F8": "Linksys",
    "20:AA:4B": "Linksys",
    "C0:56:27": "Belkin",
    "08:86:3B": "Belkin",
    "00:1F:33": "Netgear",
    "20:4E:7F": "Netgear",
    "A4:2B:8C": "Netgear",
    "C4:04:15": "Netgear",
    "E0:46:9A": "Netgear",
    "9C:3D:CF": "Netgear",
    "00:09:5B": "Netgear",
    "00:1B:2F": "Netgear",
    "00:24:B2": "Netgear",
    "00:26:F2": "Netgear",
    "B8:EC:A3": "Zyxel",
    "CC:5D:4E": "Zyxel",
    "00:1D:AA": "DrayTek",
    "00:50:7F": "DrayTek",
    "00:0E:C6": "ASIX Electronics",
    "00:E0:4C": "Realtek",
    "52:54:00": "QEMU/KVM",
    "00:1B:63": "Apple",
    "00:1E:C2": "Apple",
    "00:23:12": "Apple",
    "00:25:00": "Apple",
    "00:26:BB": "Apple",
    "28:CF:E9": "Apple",
    "3C:15:C2": "Apple",
    "40:CB:C0": "Apple",
    "5C:F9:38": "Apple",
    "68:5B:35": "Apple",
    "70:56:81": "Apple",
    "88:66:5A": "Apple",
    "98:01:A7": "Apple",
    "A4:83:E7": "Apple",
    "AC:BC:32": "Apple",
    "B8:E8:56": "Apple",
    "C8:2A:14": "Apple",
    "D0:03:4B": "Apple",
    "DC:A9:04": "Apple",
    "F0:18:98": "Apple",
    "F4:5C:89": "Apple",
    "00:12:FB": "Samsung",
    "00:16:32": "Samsung",
    "00:21:19": "Samsung",
    "10:1D:C0": "Samsung",
    "24:4B:81": "Samsung",
    "38:01:97": "Samsung",
    "50:01:BB": "Samsung",
    "78:47:1D": "Samsung",
    "8C:77:12": "Samsung",
    "A0:CC:2B": "Samsung",
    "BC:14:85": "Samsung",
    "CC:07:AB": "Samsung",
    "E4:7C:F9": "Samsung",
    "F4:42:8F": "Samsung",
    "00:1A:2B": "Ayecom",
    "00:1B:FC": "ASUSTek",
    "00:22:48": "Microsoft",
    "28:18:78": "Microsoft",
    "7C:1E:52": "Microsoft",
    "C8:3F:26": "Microsoft",
    "00:50:F2": "Microsoft",
    "00:0D:3A": "Microsoft",
    "00:1C:B3": "Apple",
    "00:23:DF": "Apple",
    "00:25:BC": "Apple",
    "00:26:08": "Apple",
    "04:0C:CE": "Apple",
    "10:DD:B1": "Apple",
    "18:AF:61": "Apple",
    "20:C9:D0": "Apple",
    "34:36:3B": "Apple",
    "48:60:BC": "Apple",
    "54:26:96": "Apple",
    "60:03:08": "Apple",
    "64:B9:E8": "Apple",
    "78:31:C1": "Apple",
    "80:E6:50": "Apple",
    "84:38:35": "Apple",
    "90:72:40": "Apple",
    "A8:20:66": "Apple",
    "B4:F0:AB": "Apple",
    "C0:CE:CD": "Apple",
    "D8:30:62": "Apple",
    "E0:AC:CB": "Apple",
    "F0:DB:F8": "Apple",
    "00:1B:21": "Intel",
    "00:1E:64": "Intel",
    "00:21:6A": "Intel",
    "00:24:D7": "Intel",
    "3C:A9:F4": "Intel",
    "48:51:B7": "Intel",
    "68:05:CA": "Intel",
    "7C:B0:C2": "Intel",
    "84:3A:4B": "Intel",
    "94:65:9C": "Intel",
    "A4:4C:C8": "Intel",
    "B4:B6:76": "Intel",
    "C8:F7:33": "Intel",
    "D4:3D:7E": "Micro-Star (MSI)",
    "4C:CC:6A": "Micro-Star (MSI)",
    "00:1E:8C": "ASUSTek",
    "E0:3F:49": "ASUSTek",
    "18:31:BF": "ASUSTek",
    "B0:6E:BF": "ASUSTek",
    "00:25:22": "ASRock",
    "70:85:C2": "ASRock",
    "A8:A1:59": "ASRock",
    "14:DA:E9": "ASUSTek",
    "00:1D:7D": "Giga-Byte",
    "1C:6F:65": "Giga-Byte",
    "50:E5:49": "Giga-Byte",
    "74:D4:35": "Giga-Byte",
    "90:2B:34": "Giga-Byte",
    "E0:D5:5E": "Giga-Byte",
    "F4:6D:04": "ASUSTek",
    "00:24:8C": "ASUSTek",
    "00:1B:FC": "ASUSTek",
    "00:14:22": "Dell",
    "00:21:9B": "Dell",
    "14:FE:B5": "Dell",
    "18:03:73": "Dell",
    "24:B6:FD": "Dell",
    "34:17:EB": "Dell",
    "54:9F:35": "Dell",
    "78:2B:CB": "Dell",
    "84:2B:2B": "Dell",
    "98:90:96": "Dell",
    "B0:83:FE": "Dell",
    "D4:BE:D9": "Dell",
    "F8:B1:56": "Dell",
    "00:17:A4": "HP",
    "00:21:5A": "HP",
    "00:25:B3": "HP",
    "10:1F:74": "HP",
    "18:A9:05": "HP",
    "2C:41:38": "HP",
    "3C:D9:2B": "HP",
    "64:51:06": "HP",
    "70:10:6F": "HP",
    "9C:8E:99": "HP",
    "B4:99:BA": "HP",
    "D8:9D:67": "HP",
    "EC:B1:D7": "HP",
    "00:21:CC": "Lenovo",
    "28:D2:44": "Lenovo",
    "54:EE:75": "Lenovo",
    "60:D9:C7": "Lenovo",
    "98:FA:9B": "Lenovo",
    "C8:5B:76": "Lenovo",
    "E8:6A:64": "Lenovo",
    "00:04:4B": "NVIDIA",
    "48:B0:2D": "NVIDIA",
    "00:07:AB": "Samsung",
    "00:1D:25": "Samsung",
    "00:15:99": "Samsung",
    "00:08:02": "Hewlett Packard",
    "00:1E:0B": "Hewlett Packard",
    "00:26:55": "Hewlett Packard",
    "00:1A:4B": "Hewlett Packard",
    "00:23:7D": "Hewlett Packard",
    "00:1F:29": "Hewlett Packard",
    "00:0E:7F": "Hewlett Packard",
    "00:10:83": "Hewlett Packard",
    "00:11:0A": "Hewlett Packard",
    "00:12:79": "Hewlett Packard",
    "00:13:21": "Hewlett Packard",
    "00:14:38": "Hewlett Packard",
    "00:14:C2": "Hewlett Packard",
    "00:15:60": "Hewlett Packard",
    "00:16:35": "Hewlett Packard",
    "00:17:08": "Hewlett Packard",
    "00:18:71": "Hewlett Packard",
    "00:18:FE": "Hewlett Packard",
    "00:19:BB": "Hewlett Packard",
    "00:1C:C4": "Hewlett Packard",
    "00:21:5A": "Hewlett Packard",
    "00:22:64": "Hewlett Packard",
    "00:24:81": "Hewlett Packard",
    "00:80:77": "Brother",
    "00:1B:A9": "Brother",
    "30:05:5C": "Brother",
    "3C:2A:F4": "Brother",
    "E8:9E:B4": "Brother",
    "00:00:48": "Epson",
    "00:26:AB": "Epson",
    "44:D2:44": "Epson",
    "AC:18:26": "Epson",
    "F8:D0:27": "Epson",
    "00:1E:8F": "Canon",
    "18:0C:AC": "Canon",
    "88:87:17": "Canon",
    "F4:81:39": "Canon",
    "00:04:20": "Logitech",
    "00:1F:20": "Logitech",
    "44:73:D6": "Logitech",
    "B8:27:EB": "Raspberry Pi",
    "00:17:C8": "Kyocera",
    "00:C0:EE": "Kyocera",
    "00:0E:58": "Sonos",
    "5C:AA:FD": "Sonos",
    "78:28:CA": "Sonos",
    "94:9F:3E": "Sonos",
    "B8:E9:37": "Sonos",
    "48:A6:B8": "Sonos",
    "34:7E:5C": "Sonos",
    "00:1D:BA": "Sony",
    "04:5D:4B": "Sony",
    "28:0D:FC": "Sony",
    "40:40:A7": "Sony",
    "78:84:3C": "Sony",
    "AC:9B:0A": "Sony",
    "F0:BF:97": "Sony",
    "FC:F1:52": "Sony",
    "00:09:BF": "Nintendo",
    "00:17:AB": "Nintendo",
    "00:1F:32": "Nintendo",
    "00:22:AA": "Nintendo",
    "34:AF:2C": "Nintendo",
    "40:D2:8A": "Nintendo",
    "58:BD:A3": "Nintendo",
    "7C:BB:8A": "Nintendo",
    "98:B6:E9": "Nintendo",
    "B8:AE:6E": "Nintendo",
    "CC:FB:65": "Nintendo",
    "E8:4E:CE": "Nintendo",
    "00:0C:E7": "MediaTek",
    "00:0E:2E": "Edimax",
    "74:DA:38": "Edimax",
    "80:1F:02": "Edimax",
    "00:1A:79": "Roku",
    "B0:A7:37": "Roku",
    "B8:3E:59": "Roku",
    "CC:6D:A0": "Roku",
    "D8:31:34": "Roku",
    "DC:3A:5E": "Roku",
    "00:FC:8B": "Amazon",
    "18:74:2E": "Amazon",
    "34:D2:70": "Amazon",
    "40:B4:CD": "Amazon",
    "44:65:0D": "Amazon",
    "50:DC:E7": "Amazon",
    "68:37:E9": "Amazon",
    "68:54:FD": "Amazon",
    "74:75:48": "Amazon",
    "74:C2:46": "Amazon",
    "84:D6:D0": "Amazon",
    "A0:02:DC": "Amazon",
    "AC:63:BE": "Amazon",
    "B4:7C:9C": "Amazon",
    "F0:27:2D": "Amazon",
    "F0:D2:F1": "Amazon",
    "FC:65:DE": "Amazon",
    "00:6B:9E": "Vizio",
    "A4:8D:3B": "Vizio",
    "00:1E:75": "LG",
    "10:68:3F": "LG",
    "20:3D:BD": "LG",
    "3C:BD:D8": "LG",
    "64:99:5D": "LG",
    "78:5D:C8": "LG",
    "A8:23:FE": "LG",
    "B4:E6:2A": "LG",
    "C4:36:6C": "LG",
    "E8:5B:5B": "LG",
    "F8:0C:F3": "LG",
    "04:E6:76": "Xiaomi",
    "14:F6:5A": "Xiaomi",
    "28:6C:07": "Xiaomi",
    "34:CE:00": "Xiaomi",
    "50:64:2B": "Xiaomi",
    "64:09:80": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "8C:BE:BE": "Xiaomi",
    "98:FA:E3": "Xiaomi",
    "C4:0B:CB": "Xiaomi",
    "D4:97:0B": "Xiaomi",
    "F0:B4:29": "Xiaomi",
    "F8:A4:5F": "Xiaomi",
    "00:9E:C8": "Xiaomi",
    "28:E3:1F": "Xiaomi",
    "64:B4:73": "Xiaomi",
    "7C:1D:D9": "Xiaomi",
    "00:E0:67": "Huawei",
    "04:F9:38": "Huawei",
    "10:47:80": "Huawei",
    "20:F3:A3": "Huawei",
    "48:46:FB": "Huawei",
    "70:72:3C": "Huawei",
    "88:53:D4": "Huawei",
    "AC:85:3D": "Huawei",
    "CC:A2:23": "Huawei",
    "E0:24:7F": "Huawei",
    "F4:C7:14": "Huawei",
    "00:1E:10": "Huawei",
}


@dataclass
class PortInfo:
    port: int
    service: str
    banner: str = ""


@dataclass
class DeviceInfo:
    ip: str
    mac: str = "Unknown"
    vendor: str = "Unknown"
    hostname: str = ""
    netbios_name: str = ""
    ssdp_info: str = ""
    latency_ms: Optional[float] = None
    open_ports: List[PortInfo] = field(default_factory=list)
    device_type: str = "Unknown"
    is_gateway: bool = False
    is_local: bool = False

    @property
    def display_name(self) -> str:
        return self.hostname or self.netbios_name or self.ssdp_info or "-"


def normalize_mac(mac: str) -> str:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(cleaned) != 12:
        return mac.upper()
    return ":".join(cleaned[i : i + 2].upper() for i in range(0, 12, 2))


def is_multicast_or_broadcast_mac(mac: str) -> bool:
    if not mac or mac == "Unknown":
        return True
    upper = mac.upper()
    if upper in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
        return True
    # IPv4 multicast MACs start with 01:00:5E, IPv6 with 33:33
    if upper.startswith("01:00:5E") or upper.startswith("33:33"):
        return True
    return False


def get_local_interfaces() -> List[Tuple[str, ipaddress.IPv4Network, str, str]]:
    """Return list of (interface_name, ipv4_network, local_ip, local_mac)."""
    results = []
    if psutil is not None:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for iface, addr_list in addrs.items():
            if iface in stats and not stats[iface].isup:
                continue
            ipv4_addr = None
            netmask = None
            mac_addr = "Unknown"
            for addr in addr_list:
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    if not addr.address.startswith("169.254."):  # skip APIPA
                        ipv4_addr = addr.address
                        netmask = addr.netmask
                elif hasattr(psutil, "AF_LINK") and addr.family == psutil.AF_LINK:
                    mac_addr = normalize_mac(addr.address)
                elif addr.family == getattr(socket, "AF_PACKET", -1):
                    mac_addr = normalize_mac(addr.address)
            if ipv4_addr and netmask:
                try:
                    net = ipaddress.IPv4Network(f"{ipv4_addr}/{netmask}", strict=False)
                    results.append((iface, net, ipv4_addr, mac_addr))
                except ValueError:
                    pass
    if not results:
        # Fallback using UDP socket trick
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
            results.append(("default", net, local_ip, "Unknown"))
        except OSError:
            pass
    return results


def get_default_gateway() -> Optional[str]:
    """Detect the default IPv4 gateway."""
    system = platform.system().lower()
    try:
        if system == "windows":
            out = subprocess.check_output(
                ["route", "print", "0.0.0.0"],
                encoding="utf-8",
                errors="replace",
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw = parts[2]
                    try:
                        ipaddress.IPv4Address(gw)
                        return gw
                    except ValueError:
                        continue
        elif system == "linux":
            out = subprocess.check_output(
                ["ip", "route", "show", "default"],
                encoding="utf-8",
                errors="replace",
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
        elif system == "darwin":
            out = subprocess.check_output(
                ["route", "-n", "get", "default"],
                encoding="utf-8",
                errors="replace",
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
    except Exception:
        pass
    return None


def ping_host(ip: str, timeout_ms: int = 350) -> Optional[float]:
    """Ping a single IPv4 host. Returns latency in ms if reachable, else None."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), ip]
    else:
        sec = max(1, (timeout_ms + 999) // 1000)
        cmd = ["ping", "-c", "1", "-W", str(sec), ip]

    start = time.perf_counter()
    try:
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            timeout=(timeout_ms / 1000.0) + 1.5,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if res.returncode == 0:
            # Try to parse exact RTT from ping output
            m = re.search(
                r"(?:time|tiempo|zeit|temps)[=<]\s*([\d.,]+)\s*ms",
                res.stdout or "",
                re.IGNORECASE,
            )
            if m:
                return float(m.group(1).replace(",", "."))
            return round(elapsed_ms, 1)
    except Exception:
        pass
    return None


def read_arp_table() -> Dict[str, str]:
    """Parse OS ARP table into {ip: normalized_mac}."""
    arp_map: Dict[str, str] = {}
    system = platform.system().lower()
    try:
        if system == "linux":
            # Prefer ip neigh if available, else /proc/net/arp
            try:
                out = subprocess.check_output(
                    ["ip", "neigh", "show"],
                    encoding="utf-8",
                    errors="replace",
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                )
                for line in out.splitlines():
                    m = re.search(
                        r"^(\d+\.\d+\.\d+\.\d+)\s+.*lladdr\s+([0-9a-fA-F:]{17})",
                        line,
                    )
                    if m:
                        mac = normalize_mac(m.group(2))
                        if not is_multicast_or_broadcast_mac(mac):
                            arp_map[m.group(1)] = mac
                if arp_map:
                    return arp_map
            except Exception:
                pass
            arp_file = Path("/proc/net/arp")
            if arp_file.exists():
                for line in arp_file.read_text().splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4:
                        ip, mac = parts[0], normalize_mac(parts[3])
                        if not is_multicast_or_broadcast_mac(mac):
                            arp_map[ip] = mac
                return arp_map

        # Windows & macOS: arp -a
        out = subprocess.check_output(
            ["arp", "-a"],
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        for line in out.splitlines():
            m = re.search(
                r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{1,2}[:-][0-9a-fA-F]{1,2}[:-][0-9a-fA-F]{1,2}[:-][0-9a-fA-F]{1,2}[:-][0-9a-fA-F]{1,2}[:-][0-9a-fA-F]{1,2})",
                line,
            )
            if m:
                ip = m.group(1)
                mac = normalize_mac(m.group(2))
                if not is_multicast_or_broadcast_mac(mac):
                    arp_map[ip] = mac
    except Exception:
        pass
    return arp_map


def ssdp_discover(timeout: float = 1.5) -> Dict[str, str]:
    """Send SSDP M-SEARCH multicast to discover UPnP device names/servers."""
    ssdp_map: Dict[str, str] = {}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    try:
        sock.sendto(msg, ("239.255.255.250", 1900))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(2048)
                ip = addr[0]
                text = data.decode("utf-8", errors="ignore")
                server_m = re.search(r"^SERVER:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
                if server_m and ip not in ssdp_map:
                    ssdp_map[ip] = server_m.group(1).strip()[:45]
            except socket.timeout:
                break
            except OSError:
                break
    except OSError:
        pass
    finally:
        sock.close()
    return ssdp_map


def query_netbios_name(ip: str, timeout: float = 0.4) -> str:
    """Query NetBIOS Node Status (UDP 137) to retrieve Windows/Samba machine name."""
    # Standard NBSTAT query packet for '*'
    packet = (
        b"\xa2\x48"  # Transaction ID
        b"\x00\x00"  # Flags
        b"\x00\x01"  # Questions: 1
        b"\x00\x00"  # Answer RRs
        b"\x00\x00"  # Authority RRs
        b"\x00\x00"  # Additional RRs
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"  # '*' encoded
        b"\x00\x21"  # Type: NBSTAT
        b"\x00\x01"  # Class: IN
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (ip, 137))
        data, _ = sock.recvfrom(1024)
        if len(data) < 57:
            return ""
        num_names = data[56]
        offset = 57
        for _ in range(num_names):
            if offset + 18 > len(data):
                break
            name_bytes = data[offset : offset + 15]
            name_type = data[offset + 15]
            flags = struct.unpack(">H", data[offset + 16 : offset + 18])[0]
            offset += 18
            # Unique (not group: bit 15 == 0) and workstation/server service (0x00 or 0x20)
            if (flags & 0x8000) == 0 and name_type in (0x00, 0x20):
                name = name_bytes.decode("ascii", errors="ignore").strip()
                if name and not name.startswith("__"):
                    return name
    except Exception:
        pass
    finally:
        sock.close()
    return ""


def reverse_dns(ip: str) -> str:
    """Resolve IP to hostname via reverse DNS."""
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        if host and host != ip:
            return host
    except Exception:
        pass
    return ""


class VendorLookup:
    """MAC OUI vendor resolver using built-in DB, persistent cache, and online APIs."""

    CACHE_PATH = Path(__file__).with_name("oui_cache.json")

    def __init__(self, allow_online: bool = True) -> None:
        self.allow_online = allow_online
        self._lock = threading.Lock()
        self._last_api_call = 0.0
        self._cache: Dict[str, str] = self._load_cache()

    def _load_cache(self) -> Dict[str, str]:
        if self.CACHE_PATH.exists():
            try:
                data = json.loads(self.CACHE_PATH.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return {str(k).upper(): str(v) for k, v in data.items()}
            except Exception:
                pass
        return {}

    def save_cache(self) -> None:
        with self._lock:
            try:
                # Only persist resolved vendors (avoid caching transient Unknown)
                resolved = {k: v for k, v in self._cache.items() if v and v != "Unknown"}
                self.CACHE_PATH.write_text(
                    json.dumps(resolved, indent=2, sort_keys=True), encoding="utf-8"
                )
            except Exception:
                pass

    def _query_online(self, prefix: str) -> str:
        prefix_hex = prefix.replace(":", "")
        # Pace online API requests to avoid HTTP 429 rate-limiting
        elapsed = time.monotonic() - self._last_api_call
        if elapsed < 0.2:
            time.sleep(0.2 - elapsed)
        self._last_api_call = time.monotonic()

        # Primary: maclookup.app v2 API
        try:
            req = urllib.request.Request(
                f"https://api.maclookup.app/v2/macs/{prefix_hex}",
                headers={"User-Agent": "ScanNET/1.0"},
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if payload.get("success") and payload.get("found"):
                    company = (payload.get("company") or "").strip()
                    if company:
                        return company
        except Exception:
            pass

        # Fallback: api.macvendors.com
        try:
            time.sleep(0.35)
            self._last_api_call = time.monotonic()
            req = urllib.request.Request(
                f"https://api.macvendors.com/{prefix}",
                headers={"User-Agent": "ScanNET/1.0"},
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                vendor = resp.read().decode("utf-8", errors="ignore").strip()
                if vendor and "errors" not in vendor.lower():
                    return vendor
        except Exception:
            pass

        return "Unknown"

    def lookup(self, mac: str) -> str:
        if not mac or mac == "Unknown":
            return "Unknown"
        prefix = mac.upper()[:8]

        with self._lock:
            if prefix in self._cache:
                return self._cache[prefix]
            if prefix in BUILTIN_OUI:
                vendor = BUILTIN_OUI[prefix]
                self._cache[prefix] = vendor
                return vendor

            # Check locally administered MAC bit (x2, x6, xA, xE in second hex digit)
            try:
                first_byte = int(prefix[:2], 16)
                if first_byte & 0x02:
                    self._cache[prefix] = "Private / Randomized MAC"
                    return "Private / Randomized MAC"
            except ValueError:
                pass

            if not self.allow_online:
                return "Unknown"

            vendor = self._query_online(prefix)
            self._cache[prefix] = vendor
            return vendor


def grab_banner(sock: socket.socket, ip: str, port: int) -> str:
    """Attempt lightweight banner grabbing on an already-connected socket."""
    try:
        sock.settimeout(0.8)
        if port in (80, 8080, 8008, 5000, 9000):
            sock.sendall(
                f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            data = sock.recv(512).decode("utf-8", errors="ignore")
            m = re.search(r"^Server:\s*(.+)$", data, re.MULTILINE | re.IGNORECASE)
            if m:
                return m.group(1).strip()[:40]
            first_line = data.splitlines()[0].strip() if data.splitlines() else ""
            return first_line[:40]
        elif port in (21, 22, 23, 25, 110, 143, 5900):
            data = sock.recv(256).decode("utf-8", errors="ignore").strip()
            if data:
                return data.splitlines()[0][:40]
    except Exception:
        pass
    return ""


def scan_ports(
    ip: str, ports: List[int], timeout: float = 0.35, fetch_banners: bool = True
) -> List[PortInfo]:
    """Scan TCP ports on a single host concurrently."""
    open_list: List[PortInfo] = []

    def check_port(port: int) -> Optional[PortInfo]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((ip, port)) == 0:
                service = COMMON_PORTS.get(port, "unknown")
                banner = grab_banner(s, ip, port) if fetch_banners else ""
                return PortInfo(port=port, service=service, banner=banner)
        except OSError:
            pass
        finally:
            s.close()
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, len(ports)))) as ex:
        for res in ex.map(check_port, ports):
            if res is not None:
                open_list.append(res)

    open_list.sort(key=lambda p: p.port)
    return open_list


def infer_device_type(dev: DeviceInfo) -> str:
    """Infer likely device role/type from collected metadata."""
    if dev.is_gateway:
        return "Router / Gateway"

    ports = {p.port for p in dev.open_ports}
    vendor_l = dev.vendor.lower()
    name_l = f"{dev.hostname} {dev.netbios_name} {dev.ssdp_info}".lower()

    if any(p in ports for p in (515, 631, 9100)) or any(
        w in vendor_l for w in ("brother", "epson", "canon", "kyocera")
    ):
        return "Printer"
    if 5001 in ports or any(w in vendor_l for w in ("synology", "qnap")):
        return "NAS / Storage"
    if 8008 in ports or 8009 in ports or any(
        w in vendor_l for w in ("roku", "sonos", "vizio")
    ) or any(w in name_l for w in ("chromecast", "tv", "bravia", "plex")):
        return "Smart TV / Media"
    if any(w in vendor_l for w in ("espressif", "philips hue", "amazon", "tuya")) or 1883 in ports or 6668 in ports:
        return "IoT / Smart Home"
    if 3389 in ports or 445 in ports or 135 in ports or dev.netbios_name:
        if "apple" in vendor_l:
            return "Mac / Apple"
        return "Windows PC"
    if "apple" in vendor_l or 548 in ports:
        return "Apple Device"
    if 22 in ports and not (3389 in ports):
        if "raspberry pi" in vendor_l:
            return "Raspberry Pi"
        return "Linux / Server"
    if any(w in vendor_l for w in ("vmware", "virtualbox", "hyper-v", "qemu")):
        return "Virtual Machine"
    if "private / randomized" in vendor_l:
        return "Mobile / Private MAC"
    if any(w in vendor_l for w in ("samsung", "xiaomi", "huawei")):
        return "Mobile / Smart Device"
    if 554 in ports:
        return "IP Camera / Stream"
    if 80 in ports or 443 in ports:
        return "Web / Network Device"
    return "Network Device"


def parse_ports_arg(ports_arg: str) -> List[int]:
    """Parse --ports argument ('none', 'common', '1-1024', '22,80,443')."""
    val = ports_arg.strip().lower()
    if val in ("none", "no", "off"):
        return []
    if val == "common":
        return sorted(COMMON_PORTS.keys())

    ports: set[int] = set()
    for part in val.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            for p in range(max(1, start), min(65535, end) + 1):
                ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


def render_rich_table(devices: List[DeviceInfo], subnet_str: str, elapsed: float) -> None:
    console = Console()
    table = Table(
        title=f"Local Network Scan — {subnet_str} ({len(devices)} devices in {elapsed:.1f}s)",
        box=box.ROUNDED,
        show_lines=False,
        header_style="bold cyan",
        expand=True,
    )
    table.add_column("IP Address", style="bold white", no_wrap=True)
    table.add_column("MAC Address", style="dim", no_wrap=True)
    table.add_column("Vendor", style="green", ratio=2)
    table.add_column("Hostname / Name", style="yellow", ratio=2)
    table.add_column("Type", style="magenta", ratio=2)
    table.add_column("Latency", justify="right", style="cyan", no_wrap=True)
    table.add_column("Open Ports / Services", style="blue", ratio=3)

    for d in devices:
        ip_label = d.ip
        if d.is_local:
            ip_label += " [bold cyan](You)[/]"
        elif d.is_gateway:
            ip_label += " [bold red](GW)[/]"

        lat_str = f"{d.latency_ms:.1f} ms" if d.latency_ms is not None else "-"
        if d.open_ports:
            port_strs = []
            for p in d.open_ports:
                s = f"{p.port}/{p.service}"
                if p.banner:
                    s += f" ({p.banner})"
                port_strs.append(s)
            ports_col = ", ".join(port_strs)
        else:
            ports_col = "-"

        table.add_row(
            ip_label,
            d.mac,
            d.vendor,
            d.display_name,
            d.device_type,
            lat_str,
            ports_col,
        )

    console.print(table)


def render_plain_table(devices: List[DeviceInfo], subnet_str: str, elapsed: float) -> None:
    print(f"\nLocal Network Scan — {subnet_str} ({len(devices)} devices in {elapsed:.1f}s)")
    print("-" * 115)
    fmt = "{:<18} {:<18} {:<22} {:<24} {:<18} {:<9} {}"
    print(fmt.format("IP Address", "MAC Address", "Vendor", "Hostname", "Type", "Latency", "Open Ports"))
    print("-" * 115)
    for d in devices:
        ip_lbl = d.ip + (" (You)" if d.is_local else " (GW)" if d.is_gateway else "")
        lat = f"{d.latency_ms:.1f}ms" if d.latency_ms is not None else "-"
        ports = ", ".join(f"{p.port}/{p.service}" for p in d.open_ports) if d.open_ports else "-"
        print(
            fmt.format(
                ip_lbl[:18],
                d.mac[:18],
                d.vendor[:22],
                d.display_name[:24],
                d.device_type[:18],
                lat[:9],
                ports,
            )
        )
    print("-" * 115)


def export_json(devices: List[DeviceInfo], path: str) -> None:
    data = [asdict(d) for d in devices]
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


def export_csv(devices: List[DeviceInfo], path: str) -> None:
    fieldnames = [
        "ip",
        "mac",
        "vendor",
        "hostname",
        "netbios_name",
        "ssdp_info",
        "device_type",
        "latency_ms",
        "is_gateway",
        "is_local",
        "open_ports",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for d in devices:
            ports_str = "; ".join(
                f"{p.port}/{p.service}" + (f" ({p.banner})" if p.banner else "")
                for p in d.open_ports
            )
            writer.writerow(
                {
                    "ip": d.ip,
                    "mac": d.mac,
                    "vendor": d.vendor,
                    "hostname": d.hostname,
                    "netbios_name": d.netbios_name,
                    "ssdp_info": d.ssdp_info,
                    "device_type": d.device_type,
                    "latency_ms": d.latency_ms if d.latency_ms is not None else "",
                    "is_gateway": d.is_gateway,
                    "is_local": d.is_local,
                    "open_ports": ports_str,
                }
            )


def print_network_info(
    iface_name: str,
    network: ipaddress.IPv4Network,
    local_ip: Optional[str],
    local_mac: str,
    gateway_ip: Optional[str],
    num_hosts: int,
    ports_count: int,
) -> None:
    """Display summary information about the local network before scanning."""
    gw_str = gateway_ip or "Unknown"
    ip_str = local_ip or "Unknown"
    ports_str = f"{ports_count} TCP ports" if ports_count > 0 else "Disabled"

    if HAS_RICH:
        console = Console()
        info_text = (
            f"[bold cyan]Interface:[/] {iface_name}    "
            f"[bold cyan]Local IP:[/] {ip_str}    "
            f"[bold cyan]Local MAC:[/] {local_mac}\n"
            f"[bold cyan]Subnet:[/] {network} ({num_hosts} hosts)    "
            f"[bold cyan]Netmask:[/] {network.netmask}    "
            f"[bold cyan]Broadcast:[/] {network.broadcast_address}\n"
            f"[bold cyan]Gateway:[/] {gw_str}    "
            f"[bold cyan]Port Scan:[/] {ports_str}"
        )
        console.print(Panel(info_text, title="Network Information", border_style="cyan", box=box.ROUNDED))
    else:
        print("=== Network Information ===")
        print(f"Interface : {iface_name} | Local IP: {ip_str} | Local MAC: {local_mac}")
        print(f"Subnet    : {network} ({num_hosts} hosts) | Netmask: {network.netmask} | Broadcast: {network.broadcast_address}")
        print(f"Gateway   : {gw_str} | Port Scan: {ports_str}")
        print("===========================\n")


def export_txt(devices: List[DeviceInfo], path: str, subnet_str: str = "", elapsed: float = 0.0) -> None:
    lines = [
        f"Local Network Scan - {subnet_str} ({len(devices)} devices in {elapsed:.1f}s) [{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}]",
        "-" * 115,
        f"{'IP Address':<18} {'MAC Address':<18} {'Vendor':<24} {'Hostname':<24} {'Type':<18} {'Latency':<9} Open Ports",
        "-" * 115,
    ]
    for d in devices:
        ip_lbl = d.ip + (" (You)" if d.is_local else " (GW)" if d.is_gateway else "")
        lat = f"{d.latency_ms:.1f}ms" if d.latency_ms is not None else "-"
        ports = ", ".join(
            f"{p.port}/{p.service}" + (f" ({p.banner})" if p.banner else "")
            for p in d.open_ports
        ) if d.open_ports else "-"
        lines.append(
            f"{ip_lbl[:18]:<18} {d.mac[:18]:<18} {d.vendor[:24]:<24} {d.display_name[:24]:<24} {d.device_type[:18]:<18} {lat[:9]:<9} {ports}"
        )
    lines.append("-" * 115)
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def export_by_extension(
    devices: List[DeviceInfo], path: str, subnet_str: str = "", elapsed: float = 0.0
) -> None:
    ext = Path(path).suffix.lower()
    if ext == ".json":
        export_json(devices, path)
    elif ext == ".csv":
        export_csv(devices, path)
    else:
        export_txt(devices, path, subnet_str=subnet_str, elapsed=elapsed)


def parse_interval(value: str) -> float:
    """Parse interval like '30', '30s', '5m', '1h' into seconds."""
    raw = value.strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([smh]?)", raw)
    if not m:
        raise ValueError(
            f"Invalid interval '{value}'. Use seconds/minutes/hours like '30s', '5m', '1h', or '60'."
        )
    amount = float(m.group(1))
    unit = m.group(2) or "s"
    multiplier = {"s": 1.0, "m": 60.0, "h": 3600.0}[unit]
    seconds = amount * multiplier
    if seconds <= 0:
        raise ValueError("Interval must be greater than 0.")
    return seconds


def device_key(dev: DeviceInfo) -> str:
    """Unique identifier for tracking a device across scans."""
    return dev.mac if dev.mac and dev.mac != "Unknown" else dev.ip


def emit_beep() -> None:
    """Emit a short audible alert."""
    if platform.system().lower() == "windows":
        try:
            import winsound
            winsound.Beep(1000, 250)
            return
        except Exception:
            pass
    print("\a", end="", flush=True)


def trigger_alerts(
    new_devs: List[DeviceInfo],
    gone_devs: List[DeviceInfo],
    beep: bool = True,
    alert_log: Optional[str] = None,
) -> None:
    """Display and optionally log/beep alerts when devices appear or disappear."""
    if not new_devs and not gone_devs:
        return

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    plain_lines = []
    rich_lines = []

    for d in new_devs:
        summary = f"{d.ip} | {d.mac} | {d.vendor} | {d.display_name} ({d.device_type})"
        plain_lines.append(f"[{ts}] [ALERT + NEW DEVICE] {summary}")
        rich_lines.append(f"[bold green]+ NEW DEVICE:[/] {summary}")

    for d in gone_devs:
        summary = f"{d.ip} | {d.mac} | {d.vendor} | {d.display_name} ({d.device_type})"
        plain_lines.append(f"[{ts}] [ALERT - DEVICE GONE] {summary}")
        rich_lines.append(f"[bold red]- DEVICE GONE:[/] {summary}")

    if HAS_RICH:
        console = Console()
        console.print(
            Panel(
                "\n".join(rich_lines),
                title=f"NETWORK ALERT ({ts})",
                border_style="bold red",
                box=box.HEAVY,
            )
        )
    else:
        print("\n" + "!" * 60)
        for line in plain_lines:
            print(line)
        print("!" * 60 + "\n")

    if beep:
        emit_beep()

    if alert_log:
        with open(alert_log, "a", encoding="utf-8") as f:
            for line in plain_lines:
                f.write(line + "\n")


def run_scan(args: argparse.Namespace) -> List[DeviceInfo]:
    start_time = time.perf_counter()
    interfaces = get_local_interfaces()

    iface_name = "Custom"
    local_ip = None
    local_mac = "Unknown"
    if args.subnet:
        network = ipaddress.IPv4Network(args.subnet, strict=False)
        for name, net, ip_addr, mac_addr in interfaces:
            if ipaddress.IPv4Address(ip_addr) in network:
                iface_name = name
                local_ip = ip_addr
                local_mac = mac_addr
                break
    else:
        if not interfaces:
            raise RuntimeError("Could not detect an active IPv4 network interface. Use --subnet.")
        chosen = interfaces[0]
        if args.interface:
            matches = [i for i in interfaces if args.interface.lower() in i[0].lower()]
            if not matches:
                available = ", ".join(f"{i[0]} ({i[1]})" for i in interfaces)
                raise RuntimeError(f"Interface '{args.interface}' not found. Available: {available}")
            chosen = matches[0]
        iface_name, network, local_ip, local_mac = chosen

    if network.num_addresses > 1024 and not args.force:
        raise RuntimeError(
            f"Subnet {network} has {network.num_addresses} addresses. "
            "Pass --force to scan subnets larger than /22 (1024 hosts)."
        )

    hosts = [str(ip) for ip in network.hosts()]
    gateway_ip = get_default_gateway()
    ports_to_scan = parse_ports_arg(args.ports)
    vendor_lookup = VendorLookup(allow_online=not args.no_vendor_api)

    if not args.quiet:
        print_network_info(
            iface_name=iface_name,
            network=network,
            local_ip=local_ip,
            local_mac=local_mac,
            gateway_ip=gateway_ip,
            num_hosts=len(hosts),
            ports_count=len(ports_to_scan),
        )

    latencies: Dict[str, float] = {}
    ssdp_map: Dict[str, str] = {}

    # Phase 1: Ping sweep + SSDP discovery in parallel
    def do_ping_sweep() -> None:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            future_to_ip = {ex.submit(ping_host, ip, args.timeout): ip for ip in hosts}
            for fut in concurrent.futures.as_completed(future_to_ip):
                ip = future_to_ip[fut]
                lat = fut.result()
                if lat is not None:
                    latencies[ip] = lat

    if HAS_RICH and not args.quiet:
        console = Console()
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
            transient=True,
        ) as progress:
            t1 = progress.add_task(f"Sweeping {network} ({len(hosts)} hosts)...", total=None)
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as bg:
                ssdp_fut = bg.submit(ssdp_discover, 1.5)
                do_ping_sweep()
                ssdp_map = ssdp_fut.result()
            progress.update(t1, completed=1, total=1)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as bg:
            ssdp_fut = bg.submit(ssdp_discover, 1.5)
            do_ping_sweep()
            ssdp_map = ssdp_fut.result()

    # Phase 2: Read OS ARP table (catches devices that didn't reply to ICMP)
    arp_map = read_arp_table()

    discovered_ips = set(latencies.keys())
    for ip in arp_map:
        try:
            if ipaddress.IPv4Address(ip) in network:
                discovered_ips.add(ip)
        except ValueError:
            pass
    if local_ip and ipaddress.IPv4Address(local_ip) in network:
        discovered_ips.add(local_ip)

    sorted_ips = sorted(discovered_ips, key=lambda s: ipaddress.IPv4Address(s))

    # Phase 3: Enrich each discovered device concurrently
    def enrich_device(ip: str) -> DeviceInfo:
        is_local = ip == local_ip
        mac = local_mac if is_local else arp_map.get(ip, "Unknown")
        vendor = vendor_lookup.lookup(mac) if mac != "Unknown" else "Unknown"
        hostname = reverse_dns(ip)
        nb_name = query_netbios_name(ip) if not is_local else socket.gethostname()
        ssdp = ssdp_map.get(ip, "")
        open_ports = (
            scan_ports(ip, ports_to_scan, fetch_banners=not args.no_banners)
            if ports_to_scan
            else []
        )
        dev = DeviceInfo(
            ip=ip,
            mac=mac,
            vendor=vendor,
            hostname=hostname,
            netbios_name=nb_name,
            ssdp_info=ssdp,
            latency_ms=latencies.get(ip),
            open_ports=open_ports,
            is_gateway=(ip == gateway_ip),
            is_local=is_local,
        )
        dev.device_type = infer_device_type(dev)
        return dev

    devices: List[DeviceInfo] = []
    if HAS_RICH and not args.quiet:
        console = Console()
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
            transient=True,
        ) as progress:
            task = progress.add_task(
                f"Inspecting {len(sorted_ips)} discovered devices...", total=len(sorted_ips)
            )
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, len(sorted_ips)))) as ex:
                futs = {ex.submit(enrich_device, ip): ip for ip in sorted_ips}
                for fut in concurrent.futures.as_completed(futs):
                    devices.append(fut.result())
                    progress.advance(task)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, len(sorted_ips)))) as ex:
            devices = list(ex.map(enrich_device, sorted_ips))

    devices.sort(key=lambda d: ipaddress.IPv4Address(d.ip))
    vendor_lookup.save_cache()
    elapsed = time.perf_counter() - start_time

    if not args.quiet:
        if HAS_RICH:
            render_rich_table(devices, str(network), elapsed)
        else:
            render_plain_table(devices, str(network), elapsed)

    if args.output:
        export_by_extension(devices, args.output, subnet_str=str(network), elapsed=elapsed)
        if not args.quiet:
            print(f"Saved report to {args.output}")
    if args.json:
        export_json(devices, args.json)
        if not args.quiet:
            print(f"Saved JSON report to {args.json}")
    if args.csv:
        export_csv(devices, args.csv)
        if not args.quiet:
            print(f"Saved CSV report to {args.csv}")

    return devices


def watch_network(args: argparse.Namespace) -> None:
    """Periodically scan the network and alert when devices appear or disappear."""
    interval_sec = parse_interval(args.watch)
    beep = not args.no_beep
    cycle = 1

    print(f"Starting periodic scan every {args.watch} ({interval_sec:.0f}s). Press Ctrl+C to stop.\n")
    baseline = run_scan(args)
    previous: Dict[str, DeviceInfo] = {device_key(d): d for d in baseline}

    while True:
        if args.count and cycle >= args.count:
            break
        if not args.quiet:
            print(f"\nWaiting {args.watch} until next scan (Ctrl+C to stop)...")
        time.sleep(interval_sec)
        cycle += 1
        if not args.quiet:
            print(f"\n--- Scan #{cycle} [{datetime.now().strftime('%H:%M:%S')}] ---")

        current_list = run_scan(args)
        current: Dict[str, DeviceInfo] = {device_key(d): d for d in current_list}

        new_devs = [d for k, d in current.items() if k not in previous]
        gone_devs = [d for k, d in previous.items() if k not in current]

        if new_devs or gone_devs:
            trigger_alerts(new_devs, gone_devs, beep=beep, alert_log=args.alert_log)
        elif not args.quiet:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] No device changes detected.")

        previous = current


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Scan local network and display detailed information for every device."
    )
    parser.add_argument(
        "-s", "--subnet",
        help="Target subnet in CIDR notation (e.g. 192.168.1.0/24). Auto-detected if omitted.",
    )
    parser.add_argument(
        "-i", "--interface",
        help="Network interface name substring to scan (e.g. 'Wi-Fi', 'Ethernet').",
    )
    parser.add_argument(
        "-p", "--ports",
        default="common",
        help="Ports to scan: 'common' (default), 'none', range '1-1024', or list '22,80,443'.",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=350,
        help="Ping timeout in milliseconds (default: 350).",
    )
    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=64,
        help="Concurrent ping workers (default: 64).",
    )
    parser.add_argument(
        "--no-banners",
        action="store_true",
        help="Disable service banner grabbing on open ports.",
    )
    parser.add_argument(
        "--no-vendor-api",
        action="store_true",
        help="Use only built-in OUI table (no online MAC vendor API calls).",
    )
    parser.add_argument(
        "-o", "--output",
        metavar="FILE",
        help="Export scan results to a file (.json, .csv, or .txt).",
    )
    parser.add_argument(
        "--json",
        metavar="FILE",
        help="Export scan results to a JSON file.",
    )
    parser.add_argument(
        "--csv",
        metavar="FILE",
        help="Export scan results to a CSV file.",
    )
    parser.add_argument(
        "--watch",
        metavar="INTERVAL",
        help="Re-scan periodically (e.g. '30s', '5m', '1h') and alert on new or missing devices.",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Maximum number of scans in --watch mode (0 = unlimited).",
    )
    parser.add_argument(
        "--alert-log",
        metavar="FILE",
        help="Append new/missing device alerts to a log file in --watch mode.",
    )
    parser.add_argument(
        "--no-beep",
        action="store_true",
        help="Disable audible beep on device alerts in --watch mode.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Allow scanning subnets larger than /22 (1024 hosts).",
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Suppress terminal table output (useful with --json or --csv).",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List detected local IPv4 network interfaces and exit.",
    )

    args = parser.parse_args()

    if args.list_interfaces:
        for name, net, ip, mac in get_local_interfaces():
            print(f"{name}: IP={ip}, Subnet={net}, MAC={mac}")
        return

    try:
        if args.watch:
            watch_network(args)
        else:
            run_scan(args)
    except KeyboardInterrupt:
        print("\nScan cancelled by user.")
    except Exception as exc:
        print(f"Error: {exc}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
