#!/usr/bin/env python3
"""ScanLan - a visual map of the network this computer is connected to.

Runs on Windows, macOS and Linux with Python 3.8+ and tkinter only.

    python scanlan.py          open the window
    python scanlan.py --cli    print the device list as text
    python scanlan.py --update-vendors    refresh scanlan_vendors.txt, the
                               manufacturer list (keep it next to this file)

It only looks at the local private network you are connected to. Use it on
networks you own or have permission to scan.
"""
import errno
import html
import http.client
import ipaddress
import json
import os
import queue
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# ---------------------------------------------------------------- customise --
TITLE = "ScanLan"
THEME = {  # ZeroRing's red, black and white
    "bg": "#080808", "panel": "#101010", "grid": "#1a1a1a", "line": "#2e2e2e",
    "text": "#ededed", "dim": "#a0a0a0", "select": "#ffffff",
    "accent": "#ff1f2d", "hover": "#ff5a64", "picked": "#4a0b11", "new": "#ff1f2d", "offline": "#4a4a4a",
}
# Device colours, decided by which of the PORTS below are open.
COLORS = {
    "ssh": "#ff1f2d",       # red: SSH is the only open port
    "ssh+": "#ff9aa0",      # light red: SSH and other ports
    "open": "#ededed",      # white: open ports, but not SSH
    "none": "#6e6e6e",      # grey: no open ports found
    "checking": "#3a3a3a",  # dark: still being checked
}
LEGEND = [("ssh", "SSH only"), ("ssh+", "SSH + other ports"), ("open", "Other ports, no SSH"),
          ("none", "No open ports found")]
# Draw a modem between the internet and the router? None = decide from the
# router's name (cable gateways have the modem built in), or set True / False.
SHOW_MODEM = None
WEB_PORTS = [80, 8080, 443, 8443, 5000, 32400]  # tried in this order by "Open web page"
# Device types are guessed from the name: first match wins. Add your own words here.
TYPE_WORDS = [
    ("Tablet", r"ipad|tablet|galaxy-tab"),
    ("Phone", r"iphone|pixel|galaxy|android|phone|oneplus|-[as]\d\d\b"),
    ("Laptop", r"laptop|macbook|notebook|thinkpad|chromebook"),
    ("Console", r"xbox|playstation|\bps[345]\b|nintendo"),
    ("TV", r"\btv\b|roku|chromecast|bravia|firetv|living-room|^\d\ds\d{3}"),
    ("Printer", r"printer|epson|canon|brother|officejet|laserjet"),
    ("Server", r"raspberry|server|\bnas\b|synology|linux"),
    ("Smart device", r"^esp|tasmota|shelly|plug|bulb|camera|homepod|audioaccessory|echo|nest|\bring\b"),
    ("Desktop", r"desktop|\bpc\b|\brig\b|imac|macmini|^mac\d"),
]
# Friendly brand names, shown in place of a cryptic host name when a signal
# (host, mDNS name, model or manufacturer) makes the brand clear. First match
# wins, so more specific patterns come first.
BRAND_NAMES = [
    ("Xbox", r"xbox"),
    ("PlayStation", r"playstation|\bps[345]\b"),
    ("Nintendo Switch", r"nintendo"),
    ("Apple TV", r"apple ?tv|appletv"),
    ("iPhone", r"iphone"),
    ("iPad", r"ipad"),
    ("MacBook", r"macbook"),
    ("iMac", r"imac"),
    ("Mac mini", r"mac ?mini|macmini"),
    ("HomePod", r"homepod|audioaccessory"),
    ("Galaxy Tab", r"galaxy[ -]?tab"),
    ("Galaxy phone", r"galaxy"),
    ("Pixel", r"pixel"),
    ("Roku", r"roku"),
    ("Chromecast", r"chromecast"),
    ("Fire TV", r"fire ?tv|firetv"),
    ("Amazon Echo", r"\becho\b|alexa"),
    ("Sonos", r"sonos"),
    ("Raspberry Pi", r"raspberry|raspberrypi|\brpi\b"),
    ("Synology NAS", r"synology"),
    ("QNAP NAS", r"qnap"),
]
# The same, for the manufacturer's name. Only used when nothing better is known.
VENDOR_WORDS = [
    ("Printer", r"canon|epson|brother|lexmark|xerox|kyocera"),
    ("Console", r"nintendo|sony interactive"),
    ("TV", r"roku|vizio|\btcl\b|hisense|lg electronics"),
    ("Smart device", r"espressif|tuya|sonos|signify|philips light|wyze|\bring\b|ecobee|nest labs|shelly|"
                     r"amazon|belkin|irobot|resideo|chamberlain"),
    ("Server", r"raspberry|synology|qnap"),
]
AUTO_SCAN = 5       # minutes between automatic scans, until changed in the window
FORGET_DAYS = 30    # stop showing devices that have been gone this long
WIFI_TYPES = {"Phone", "Tablet", "Laptop", "TV"}  # assumed to be wireless
PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "NetBIOS",
    443: "HTTPS", 445: "File sharing", 548: "AFP", 554: "Camera (RTSP)",
    631: "Printer (IPP)", 1883: "MQTT", 3306: "MySQL", 3389: "Remote Desktop",
    5000: "UPnP/Web", 5900: "VNC", 8009: "Chromecast", 8080: "HTTP alt",
    8443: "HTTPS alt", 9100: "Printer", 32400: "Plex",
}
# -----------------------------------------------------------------------------

NAMES_FILE = Path.home() / ".scanlan_names.json"
HISTORY_FILE = Path.home() / ".scanlan_history.json"
PACKAGED = getattr(sys, "frozen", False)  # running as the standalone app
VENDORS_FILE = Path(sys.executable if PACKAGED else __file__).resolve().with_name("scanlan_vendors.txt")
BUNDLED_VENDORS = Path(__file__).resolve().with_name("scanlan_vendors.txt")  # inside the standalone app
VENDORS_URL = "https://www.wireshark.org/download/automated/data/manuf"
VENDORS = {}  # filled from VENDORS_FILE on first use
WINDOWS = sys.platform == "win32"
MAC = sys.platform == "darwin"


# ================================================================= network ==
def run(*cmd):
    """Run a system command and return its text output ('' on failure)."""
    flags = {"creationflags": 0x08000000} if WINDOWS else {}  # no console popup
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              stdin=subprocess.DEVNULL, timeout=20, **flags
                              ).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""


def norm_mac(text):
    """Normalise a MAC address; macOS drops leading zeros (a4:b:c:...)."""
    return ":".join(p.zfill(2) for p in re.split("[:-]", text.lower()))


def parse_windows(text):
    rows = json.loads(text) if text.strip() else []
    rows = rows if isinstance(rows, list) else [rows]
    for r in sorted(rows, key=lambda r: r["metric"]):
        if ipaddress.ip_address(r["ip"]).is_private:
            return r["ip"], int(r["prefix"]), r["gw"], bool(re.search("wi-?fi|wireless|802.11", r["nic"], re.I))
    return None


def parse_linux_route(text):
    """Default route from /proc/net/route -> (interface, gateway)."""
    best = None
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) > 7 and f[1] == "00000000" and int(f[3], 16) & 2:
            gw = socket.inet_ntoa(struct.pack("<L", int(f[2], 16)))
            if best is None or int(f[6]) < best[0]:
                best = (int(f[6]), f[0], gw)
    return best[1:] if best else None


def parse_mac_ifconfig(text):
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask 0x([0-9a-f]{8})", text)
    return (m[1], bin(int(m[2], 16)).count("1")) if m else None


def parse_arp(text):
    """Parse BSD/macOS/Linux `arp -an` output -> {ip: mac}."""
    found = re.findall(r"\((\d+\.\d+\.\d+\.\d+)\) at ((?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2})", text)
    return {ip: norm_mac(mac) for ip, mac in found}


def parse_proc_arp(text):
    out = {}
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) >= 4 and int(f[2], 16) & 2 and f[3] != "00:00:00:00:00:00":
            out[f[0]] = norm_mac(f[3])
    return out


def local_network():
    """Return (my_ip, gateway_ip, network, on_wifi) for the active connection."""
    info = None
    if WINDOWS:
        info = parse_windows(run("powershell", "-NoProfile", "-Command", (
            "@(Get-NetIPConfiguration | Where-Object {$_.IPv4DefaultGateway} | ForEach-Object {"
            "[pscustomobject]@{ip=@($_.IPv4Address)[0].IPAddress;prefix=@($_.IPv4Address)[0].PrefixLength;"
            "gw=@($_.IPv4DefaultGateway)[0].NextHop;nic=\"$($_.InterfaceAlias) $($_.InterfaceDescription)\";"
            "metric=[int]$_.NetIPv4Interface.InterfaceMetric+[int]@($_.IPv4DefaultGateway)[0].RouteMetric}})"
            " | ConvertTo-Json -Compress")))
    elif MAC:
        route = run("/sbin/route", "-n", "get", "default")
        gw = re.search(r"gateway: (\d+\.\d+\.\d+\.\d+)", route)
        iface = re.search(r"interface: (\S+)", route)
        if gw and iface:
            addr = parse_mac_ifconfig(run("/sbin/ifconfig", iface[1]))
            ports = run("/usr/sbin/networksetup", "-listallhardwareports")
            wifi = bool(re.search(r"Wi-Fi\s+Device: " + re.escape(iface[1]) + r"\b", ports))
            info = addr and (*addr, gw[1], wifi)
    else:
        try:
            route = parse_linux_route(Path("/proc/net/route").read_text())
        except OSError:
            route = None
        if route:
            m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)",
                          run("ip", "-o", "-4", "addr", "show", "dev", route[0]))
            info = m and (m[1], int(m[2]), route[1], route[0].startswith("wl"))
    if not info:
        raise RuntimeError("No local network found. Check your Wi-Fi or cable connection.")
    ip, prefix, gw, wifi = info
    if not ipaddress.ip_address(ip).is_private:
        raise RuntimeError("This connection is not a private network, so it won't be scanned.")
    # Very large networks are limited to the 256 addresses around this computer.
    return ip, gw, ipaddress.ip_network(f"{ip}/{max(prefix, 24)}", strict=False), wifi


def send_arp(ip):
    """Windows: ask for the MAC of one address directly. None if no answer."""
    import ctypes
    buf = (ctypes.c_ubyte * 8)()
    size = ctypes.c_ulong(8)
    dest = struct.unpack("<L", socket.inet_aton(ip))[0]
    err = ctypes.windll.iphlpapi.SendARP(ctypes.c_ulong(dest), 0, buf, ctypes.byref(size))
    return ":".join(f"{b:02x}" for b in buf[:6]) if err == 0 and size.value >= 6 else None


def neighbours_by_arp(ips, progress):
    """macOS/Linux: a tiny UDP packet makes the OS look up each address (no root)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        for i, ip in enumerate(ips):
            try:
                s.sendto(b"", (ip, 9))
            except OSError:
                pass
            if i % 32 == 31:
                time.sleep(0.25)
            progress(0.6 * (i + 1) / len(ips))
    for step in range(12):  # give slow or sleeping devices time to answer
        time.sleep(0.25)
        progress(0.6 + 0.4 * (step + 1) / 12)
    try:
        table = parse_proc_arp(Path("/proc/net/arp").read_text())
    except OSError:
        table = parse_arp(run("/usr/sbin/arp", "-an") or run("arp", "-an"))
    wanted = set(ips)
    return {ip: mac for ip, mac in table.items() if ip in wanted}


def hostname(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
        return "" if name == ip else name.split(".")[0]
    except OSError:
        return ""


# ---- manufacturer lookup
def clean(text, limit=48):
    """Names come from other devices, so keep them short and printable."""
    return " ".join("".join(ch if ch.isprintable() else " " for ch in str(text)).split())[:limit]


def parse_vendors(text):
    """Wireshark 'manuf' format -> {hex prefix: name}."""
    out = {}
    for line in text.splitlines():
        f = [x.strip() for x in line.split("\t")]
        if line.startswith("#") or len(f) < 2:
            continue
        block, _, bits = f[0].partition("/")
        out[re.sub("[^0-9a-f]", "", block.lower())[:int(bits or 24) // 4]] = clean(f[-1])
    return out


def update_vendors():
    """Download the manufacturer list. Its publisher asks for at most once a week."""
    request = urllib.request.Request(VENDORS_URL, headers={"User-Agent": "scanlan"})
    with urllib.request.urlopen(request, timeout=60) as reply:
        table = parse_vendors(reply.read(20_000_000).decode("utf-8", "replace"))
    if len(table) < 10000:
        raise RuntimeError("The downloaded manufacturer list looks incomplete, so it was not saved.")
    VENDORS_FILE.write_text("".join(f"{k}\t{v}\n" for k, v in table.items()), "utf-8")
    VENDORS.clear()
    return len(table)


def vendor(mac):
    if not VENDORS:
        source = VENDORS_FILE if VENDORS_FILE.exists() else BUNDLED_VENDORS
        try:
            VENDORS.update(line.split("\t", 1) for line in source.read_text("utf-8").splitlines())
        except (OSError, ValueError):
            VENDORS[""] = ""  # no list: remember that instead of retrying
    digits = mac.replace(":", "")
    if not digits or int(digits[:2], 16) & 2:  # randomised addresses have no maker
        return ""
    return next((VENDORS[digits[:n]] for n in (9, 7, 6) if digits[:n] in VENDORS), "")


# ---- asking devices to introduce themselves: mDNS (Bonjour) and SSDP (UPnP)
SERVICES = ["_googlecast", "_airplay", "_raop", "_ipp", "_ipps", "_printer", "_pdl-datastream", "_hap",
            "_device-info", "_androidtvremote2", "_esphomelib", "_spotify-connect", "_smb", "_ssh",
            "_workstation", "_companion-link", "_sonos", "_matter"]


def dns_query(names):
    """One multicast-DNS packet asking for the PTR record of each name."""
    body = b""
    for name in names:
        body += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
        body += struct.pack(">HH", 12, 0x8001)  # PTR, please answer me directly
    return struct.pack(">6H", 0, 0, len(names), 0, 0, 0) + body


def dns_name(data, pos):
    parts, end = [], None
    for _ in range(64):  # a hostile packet could loop forever
        size = data[pos]
        if size >= 0xC0:
            end = end or pos + 2
            pos = (size & 0x3F) << 8 | data[pos + 1]
        elif size == 0:
            return parts, end or pos + 1
        else:
            parts.append(data[pos + 1:pos + 1 + size].decode("utf-8", "replace"))
            pos += 1 + size
    raise ValueError("bad DNS name")


def parse_dns(data):
    """-> [(name parts, type, value)]; malformed packets give what was readable."""
    records = []
    try:
        counts = struct.unpack(">6H", data[:12])
        pos = 12
        for _ in range(counts[2]):
            pos = dns_name(data, pos)[1] + 4
        for _ in range(sum(counts[3:])):
            name, pos = dns_name(data, pos)
            kind, _, _, size = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            if kind == 12:
                records.append((name, kind, dns_name(data, pos)[0]))
            elif kind == 1 and size == 4:
                records.append((name, kind, socket.inet_ntoa(data[pos:pos + 4])))
            elif kind == 16:
                text, p = {}, pos
                while p < pos + size:
                    k, _, v = data[p + 1:p + 1 + data[p]].decode("utf-8", "replace").partition("=")
                    text[k.lower()] = v
                    p += 1 + data[p]
                records.append((name, kind, text))
            pos += size
    except (IndexError, struct.error, ValueError):
        pass
    return records


def ask(me, target, packets, seconds):
    """Send multicast packets, return [(sender ip, reply)]."""
    replies = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(me))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            s.bind((me, 0))
            end, resend = time.time() + seconds, [time.time(), time.time() + seconds / 3]
            while time.time() < end and len(replies) < 3000:
                if resend and time.time() >= resend[0]:
                    resend.pop(0)
                    for p in packets:
                        s.sendto(p, target)
                s.settimeout(0.2)
                try:
                    data, sender = s.recvfrom(9000)
                    replies.append((sender[0], data))
                except OSError:
                    pass  # timeout, or an unreachable notice on Windows
    except OSError:
        pass
    return replies


def read_mdns(replies):
    """-> {ip: {name, model, services}}"""
    out = {}
    for ip, data in replies:
        about = out.setdefault(ip, {"name": "", "model": "", "services": []})
        for name, kind, value in parse_dns(data):
            full = value if kind == 12 else name
            at = next((i for i, p in enumerate(full) if p.startswith("_")), None)
            if kind not in (12, 16) or at is None:
                continue
            service = full[at]
            if service not in about["services"] and service != "_services":
                about["services"].append(service)
            text = value if kind == 16 else {}
            # _raop uses "md" for something else
            model = (service != "_raop" and text.get("md")) or text.get("ty") or text.get("model") or text.get("am")
            if model:
                about["model"] = clean(model)
            title = text.get("fn") or (full[0].split("@")[-1] if at == 1 and service in (
                "_airplay", "_raop", "_ipp", "_ipps", "_printer", "_device-info", "_companion-link", "_smb") else "")
            if title and (text.get("fn") or not about["name"]):
                about["name"] = clean(title)
    return out


def mdns_hostnames(me, ips):
    """Ask devices for their own .local name -> {ip: name}"""
    asked = {".".join(reversed(ip.split("."))) + ".in-addr.arpa": ip for ip in ips}
    names = list(asked)
    packets = [dns_query(names[i:i + 20]) for i in range(0, len(names), 20)]
    out = {}
    for _, data in ask(me, ("224.0.0.251", 5353), packets, 2):
        for name, kind, value in parse_dns(data):
            ip = asked.get(".".join(name).lower())
            if kind == 12 and ip and value:
                out[ip] = clean(value[0])
    return out


def upnp_details(ip, location):
    """Read the description page a device advertised, only from that same device."""
    try:
        url = urllib.parse.urlsplit(location)
        if url.scheme != "http" or url.hostname != ip:
            return {}
        link = http.client.HTTPConnection(ip, url.port or 80, timeout=3)
        try:
            link.request("GET", (url.path or "/") + ("?" + url.query if url.query else ""))
            page = link.getresponse().read(200_000).decode("utf-8", "replace")
        finally:
            link.close()
    except (OSError, ValueError, http.client.HTTPException):
        return {}

    def field(tag):
        m = re.search(rf"<{tag}>([^<]*)</{tag}>", page)
        return clean(html.unescape(m[1])) if m else ""
    kind = field("deviceType").split(":")
    return {"name": field("friendlyName"), "model": field("modelName"), "maker": field("manufacturer"),
            "services": [kind[-2]] if len(kind) > 2 else []}


def discover(me):
    """-> {ip: {name, model, maker, services}} for devices that introduce themselves."""
    search = [("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
               f"MX: 2\r\nST: {st}\r\n\r\n").encode() for st in ("upnp:rootdevice", "ssdp:all")]
    with ThreadPoolExecutor(16) as pool:
        bonjour = pool.submit(ask, me, ("224.0.0.251", 5353),
                              [dns_query([f"{s}.{p}.local" for s in SERVICES for p in ("_tcp",)])], 4)
        pages = set()
        for ip, data in ask(me, ("239.255.255.250", 1900), search, 4):
            m = re.search(rb"^location:\s*(\S+)", data, re.I | re.M)
            if m and sum(p[0] == ip for p in pages) < 4:
                pages.add((ip, m[1].decode("ascii", "replace")))
        out = read_mdns(bonjour.result())
        for (ip, _), info in zip(pages, pool.map(lambda p: upnp_details(*p), pages)):
            about = out.setdefault(ip, {"name": "", "model": "", "services": []})
            for k, v in info.items():
                if k == "services":
                    about[k] = sorted(set(about[k]) | set(v))
                elif v and not about.get(k):
                    about[k] = v
    return out


def scan(progress=lambda fraction: None):
    """Find devices. Returns (network, [device dicts]) sorted by address."""
    me, gw, net, wifi = local_network()
    ips = [str(h) for h in net.hosts() if str(h) != me]
    with ThreadPoolExecutor(1) as side:
        talk = side.submit(discover, me)
        if WINDOWS:
            found = {}
            with ThreadPoolExecutor(len(ips)) as pool:
                for attempt in range(2):  # sleeping phones often miss the first request
                    todo = [ip for ip in ips if ip not in found]
                    for i, (ip, mac) in enumerate(zip(todo, pool.map(send_arp, todo))):
                        progress((attempt + (i + 1) / len(todo)) / 2)
                        if mac:
                            found[ip] = mac
        else:
            found = neighbours_by_arp(ips, progress)
        about = talk.result()
    found.setdefault(gw, "")
    found[me] = ""
    with ThreadPoolExecutor(33) as pool:
        local = pool.submit(mdns_hostnames, me, list(found))
        names = dict(zip(found, pool.map(hostname, found)))
        for ip, name in local.result().items():
            names[ip] = names.get(ip) or name
    names[me] = socket.gethostname().split(".")[0]
    devices, taken = [], set()
    for ip in sorted(found, key=lambda ip: (ip != gw, ipaddress.ip_address(ip))):
        mac, info = found[ip], about.get(ip, {})
        # Wi-Fi extenders can answer for several devices with one MAC address.
        ident = "self" if ip == me else f"{mac}@{ip}" if mac in taken else mac or ip
        taken.add(mac)
        devices.append({
            "id": ident, "ip": ip, "mac": mac, "host": names[ip],
            "kind": "router" if ip == gw else "self" if ip == me else "device",
            "wifi": wifi if ip == me else None, "name": info.get("name", ""), "model": info.get("model", ""),
            "vendor": vendor(mac) or info.get("maker", ""), "services": info.get("services", [])})
    return net, sorted(devices, key=lambda d: ipaddress.ip_address(d["ip"]))


# ================================================================= history ==
def load_history():
    try:
        data = json.loads(HISTORY_FILE.read_text("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_json(path, data):
    """Write to a temporary file first, so a crash can't damage the saved one."""
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(data, indent=1), "utf-8")
    temp.replace(path)


def network_key(history, devices):
    """Tell networks apart by their router, as many share the same addresses."""
    router = next(d for d in devices if d["kind"] == "router")
    if router["mac"]:
        return router["mac"]
    macs = {d["mac"] for d in devices if d["mac"]}  # router stayed silent: best match
    best = max(history, key=lambda k: len(macs & set(history[k])), default=None)
    return best if best and macs & set(history[best]) else router["ip"]


def remember(known, devices, now):
    """Merge a scan into `known` ({id: device}). Returns the ids never seen before.

    Everything in the very first scan of a network counts as known.
    """
    first_scan, fresh = not known, []
    for d in devices:
        old = known.get(d["id"], {})
        entry = dict(d, first=old.get("first", now), last=now, new=old.get("new", False))
        for field in ("host", "name", "model", "vendor", "services"):
            entry[field] = d[field] or old.get(field) or d[field]
        if not old and not first_scan and d["kind"] == "device":
            entry["new"] = True
            fresh.append(d["id"])
        known[d["id"]] = entry
    for ident in [i for i, e in known.items() if now - e["last"] > FORGET_DAYS * 86400]:
        del known[ident]
    return fresh


def ago(seconds):
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = int(seconds // size)
            return f"{n} {unit}{'s' if n > 1 else ''} ago"
    return "just now"


def open_ports(ip):
    """Check the PORTS list on one device."""
    def check(port):
        try:
            with socket.create_connection((ip, port), timeout=2.5):
                return port
        except OSError:
            return None
    with ThreadPoolExecutor(len(PORTS)) as pool:
        return [p for p in pool.map(check, PORTS) if p]


# Errors that mean this computer ran short of sockets, not that the port is closed.
BUSY = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM, errno.EADDRNOTAVAIL, 10024, 10055}


def port_open(ip, port, timeout):
    for attempt in range(50):
        try:
            with socket.create_connection((ip, port), timeout=timeout) as s:
                # Scanning this computer, a socket can end up connected to itself.
                return s.getsockname() != s.getpeername()
        except OSError as e:
            if e.errno not in BUSY:
                return False
            time.sleep(0.1)
    return False


def scan_all_ports(ip, progress=lambda done, found: None, stop=None, ports=range(1, 65536),
                   workers=1000 if WINDOWS else 500,  # Linux allows about 1000 open files
                   timeout=1.5):
    """Try every TCP port on one device and return the open ones, lowest first.

    `progress(done, found)` is called as it goes. Setting the `stop` event ends it early."""
    stop = stop or threading.Event()
    todo, found, done, lock = iter(ports), [], 0, threading.Lock()

    def work():
        nonlocal done
        while not stop.is_set():
            with lock:
                port = next(todo, None)
            if port is None:
                return
            up = port_open(ip, port, timeout)
            with lock:
                done += 1
                if up:
                    found.append(port)

    threads = [threading.Thread(target=work, daemon=True) for _ in range(min(workers, len(ports)))]
    for t in threads:
        t.start()
    while True:
        alive = next((t for t in threads if t.is_alive()), None)
        if alive:
            alive.join(0.2)
        with lock:
            progress(done, sorted(found))
        if not alive:
            return sorted(found)


def port_name(port):
    """What usually listens on a port, or ''. It's a guess from the number, not a check."""
    if port in PORTS:
        return PORTS[port]
    try:
        return socket.getservbyport(port, "tcp")
    except (OSError, OverflowError):
        return ""


def ports_text(ports, most=20):
    """Open ports as one line for the side panel."""
    shown = ", ".join(f"{p} {port_name(p)}".strip() for p in ports[:most])
    return shown + (f" and {len(ports) - most} more" if len(ports) > most else "")


def category(ports):
    """Which COLORS entry a device gets. `ports` is None while checking."""
    if ports is None:
        return "checking"
    if 22 in ports:
        return "ssh+" if len(ports) > 1 else "ssh"
    return "open" if ports else "none"


def guess_type(device, ports):
    """Best guess at what a device is: name, then services, ports, maker and MAC."""
    for text in (device["host"], device.get("name", ""), device.get("model", "")):
        for kind, words in TYPE_WORDS:
            if re.search(words, text, re.I):
                return kind
    services, ports = set(device.get("services") or ()), set(ports or ())
    if services & {"_ipp", "_ipps", "_printer", "_pdl-datastream", "Printer"} or ports & {631, 9100}:
        return "Printer"
    if services & {"_hap", "_esphomelib", "_sonos", "_matter"} or ports & {554, 1883}:
        return "Smart device"
    if services & {"_googlecast", "_androidtvremote2", "_airplay", "MediaRenderer"} or 8009 in ports:
        return "TV"
    for kind, words in VENDOR_WORDS:
        if re.search(words, device.get("vendor", ""), re.I):
            return kind
    if ports & {445, 3389} or device["kind"] == "self":
        return "Desktop"
    if device["mac"] and int(device["mac"][:2], 16) & 2:
        return "Phone"  # phones hide behind randomised MAC addresses
    return "Unknown"


def brand_name(device):
    """A friendly brand name (Xbox, iPhone, Roku...) when a signal makes it
    clear, else '' so the caller falls back to the general type."""
    fields = (device["host"], device.get("name", ""), device.get("model", ""), device.get("vendor", ""))
    for friendly, words in BRAND_NAMES:
        if any(re.search(words, text, re.I) for text in fields):
            return friendly
    return ""


def display_name(device, custom, kind):
    """The primary label: a manual rename wins, then a brand name, then the
    general type."""
    return custom or brand_name(device) or kind


def name_matches(haystack, query):
    """Case-insensitive substring match for the device-list search box; an
    empty query matches everything."""
    return query.strip().lower() in haystack.lower()


def ssh_command(ip, user):
    """The command that opens a terminal window with an SSH session."""
    if user and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", user):
        raise ValueError("that user name has unsupported characters.")
    target = f"{user}@{ip}" if user else ip
    if WINDOWS:
        return ["cmd", "/k", "ssh", target]
    if MAC:
        return ["osascript", "-e", f'tell application "Terminal" to do script "ssh {target}"',
                "-e", 'tell application "Terminal" to activate']
    for terminal, flag in (("x-terminal-emulator", "-e"), ("gnome-terminal", "--"), ("konsole", "-e"),
                           ("xfce4-terminal", "-x"), ("kitty", "--"), ("xterm", "-e")):
        path = shutil.which(terminal)
        # Debian can make Zutty the default terminal, and its window closes at once.
        if path and os.path.basename(os.path.realpath(path)) != "zutty":
            return [terminal, flag, "ssh", target]
    raise ValueError(f"no terminal program found. Run: ssh {target}")


# =============================================================== interface ==
# Icons are drawn from simple shapes on a -10..10 grid:
#   box/oval = outlined, BOX/OVAL = filled, line = points, arc = wi-fi wave
ICONS = {
    "Internet": [("oval", -10, -10, 10, 10), ("oval", -4.5, -10, 4.5, 10), ("line", -10, 0, 10, 0),
                 ("line", -8.6, -5, 8.6, -5), ("line", -8.6, 5, 8.6, 5)],
    "Modem": [("box", -5, -10, 5, 9), ("BOX", -7, 8, 7, 10), ("OVAL", -1, -7, 1, -5),
              ("OVAL", -1, -3, 1, -1), ("OVAL", -1, 1, 1, 3)],
    "Router": [("line", -8, 3, -8, -7), ("line", 8, 3, 8, -7), ("box", -11, 2, 11, 9),
               ("OVAL", -7, 4.5, -5, 6.5), ("OVAL", -3, 4.5, -1, 6.5), ("OVAL", 1, 4.5, 3, 6.5),
               ("arc", 0, -1, 4), ("arc", 0, -1, 8), ("OVAL", -1, -2, 1, 0)],
    "Desktop": [("box", -10, -9, 5, 3), ("line", -2.5, 3, -2.5, 7), ("line", -7, 7, 2, 7),
                ("box", 7, -9, 12, 7), ("line", 8.5, -6, 10.5, -6)],
    "Laptop": [("box", -8, -8, 8, 3), ("BOX", -11, 5, 11, 7.5)],
    "Phone": [("box", -5, -10, 5, 10), ("line", -1.5, 7.5, 1.5, 7.5)],
    "Tablet": [("box", -8, -10, 8, 10), ("line", -2, 7.5, 2, 7.5)],
    "TV": [("box", -11, -8, 11, 5), ("line", -5, 8, 5, 8), ("line", 0, 5, 0, 8)],
    "Printer": [("box", -6, -10, 6, -3), ("box", -10, -3, 10, 5), ("box", -6, 2, 6, 10), ("OVAL", 6, -1, 8, 1)],
    "Server": [("box", -9, -9, 9, -3), ("box", -9, -3, 9, 3), ("box", -9, 3, 9, 9),
               ("OVAL", 5, -7, 7, -5), ("OVAL", 5, -1, 7, 1), ("OVAL", 5, 5, 7, 7)],
    "Console": [("box", -11, -5, 11, 6), ("line", -7, 0.5, -3, 0.5), ("line", -5, -1.5, -5, 2.5),
                ("OVAL", 3, 0, 5, 2), ("OVAL", 6, -2, 8, 0)],
    "Smart device": [("oval", -6, -10, 6, 2), ("line", -3, 2, -3, 6, 3, 6, 3, 2), ("line", -2, 9, 2, 9)],
    "Unknown": [("box", -9, -9, 9, 9), ("OVAL", -5.5, -1.5, -2.5, 1.5), ("OVAL", -1.5, -1.5, 1.5, 1.5),
                ("OVAL", 2.5, -1.5, 5.5, 1.5)],
}
TYPES = sorted(set(ICONS) - {"Internet", "Modem", "Router", "Unknown"}) + ["Unknown"]


def load_names():
    try:
        data = json.loads(NAMES_FILE.read_text("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


class App:
    def __init__(self):
        import tkinter as tk
        from tkinter import font as tkfont, simpledialog, ttk
        self.tk, self.ttk, self.dialog = tk, ttk, simpledialog
        if WINDOWS:
            import ctypes
            try:
                ctypes.windll.shcore.SetProcessDpiAwareness(1)
            except (AttributeError, OSError):
                pass
        self.root = root = tk.Tk(className="ScanLan")
        if WINDOWS and PACKAGED:
            try:
                root.iconbitmap(default=sys.executable)
            except tk.TclError:
                pass
        self.px = max(1.0, root.winfo_fpixels("1i") / 96)  # sharp on hi-dpi screens
        family = "Segoe UI" if WINDOWS else "Helvetica Neue" if MAC else "DejaVu Sans"
        self.names, self.devices, self.net = load_names(), [], None
        self.fonts = [(tkfont.Font(root, family=family, size=size, weight=weight), size)
                      for size, weight in ((10, "normal"), (9, "normal"), (15, "bold"))]
        self.font, self.small, self.big = (f for f, _ in self.fonts)
        self.selected, self.ports, self.busy = None, {}, False
        self.history, self.known, self.last_scan, self.shown = load_history(), {}, 0, []
        self.events = queue.Queue()
        self.full = None  # the all-ports scan window, while there is one

        T, s = THEME, self.px
        root.title(TITLE)
        root.configure(bg=T["bg"])
        root.geometry(f"{int(1240 * s)}x{int(780 * s)}")
        root.minsize(int(760 * s), int(480 * s))
        st = ttk.Style(root)
        st.theme_use("clam")  # the one built-in theme that can be recoloured everywhere
        st.configure("TButton", background=T["grid"], foreground=T["text"], font=self.font,
                     bordercolor=T["line"], lightcolor=T["grid"], darkcolor=T["grid"], padding=6)
        st.map("TButton", background=[("active", T["line"])], foreground=[("disabled", T["dim"])])
        st.configure("Go.TButton", background=T["accent"], foreground=T["bg"],
                     bordercolor=T["accent"], lightcolor=T["accent"], darkcolor=T["accent"])
        st.map("Go.TButton", background=[("disabled", T["grid"]), ("active", T["hover"])])
        st.configure("Treeview", background=T["panel"], fieldbackground=T["panel"], borderwidth=0,
                     bordercolor=T["line"], lightcolor=T["panel"], darkcolor=T["panel"],
                     foreground=T["text"], font=self.small, rowheight=int(25 * s))
        self.style = st
        self.text_size(0)
        for keys, step in ((("equal", "plus", "KP_Add"), 10), (("minus", "KP_Subtract"), -10), (("Key-0", "KP_0"), None)):
            for key in keys:
                root.bind(f"<Control-{key}>", lambda e, step=step: self.text_size(step))
        st.configure("Treeview.Heading", background=T["grid"], foreground=T["dim"],
                     font=self.small, relief="flat")
        st.map("Treeview.Heading", background=[("active", T["grid"])])
        st.map("Treeview", background=[("selected", T["picked"])], foreground=[("selected", T["select"])])
        st.configure("TCombobox", fieldbackground=T["grid"], background=T["grid"], foreground=T["text"],
                     arrowcolor=T["text"], bordercolor=T["line"], lightcolor=T["grid"], darkcolor=T["grid"])
        st.map("TCombobox", fieldbackground=[("readonly", T["grid"])],
               foreground=[("disabled", T["dim"]), ("readonly", T["text"])],
               selectbackground=[("readonly", T["grid"])], selectforeground=[("readonly", T["text"])])
        for opt, val in (("background", T["panel"]), ("foreground", T["text"]), ("selectBackground", T["line"])):
            root.option_add("*TCombobox*Listbox." + opt, val)
        st.configure("Vertical.TScrollbar", background=T["line"], troughcolor=T["bg"], bordercolor=T["bg"],
                     arrowcolor=T["text"], lightcolor=T["line"], darkcolor=T["line"])
        st.map("Vertical.TScrollbar", background=[("disabled", T["bg"])], arrowcolor=[("disabled", T["bg"])])
        st.configure("TEntry", fieldbackground=T["grid"], foreground=T["text"], insertcolor=T["text"],
                     bordercolor=T["line"], lightcolor=T["grid"], darkcolor=T["grid"])
        st.map("TEntry", bordercolor=[("focus", T["accent"])])
        st.configure("New.TButton", foreground=T["new"])
        st.configure("TCheckbutton", background=T["bg"], foreground=T["dim"], font=self.small,
                     indicatorbackground=T["grid"], indicatorforeground=T["text"])
        st.map("TCheckbutton", background=[("active", T["bg"])], indicatorbackground=[("selected", T["accent"])])
        st.configure("TProgressbar", background=T["accent"], troughcolor=T["grid"],
                     bordercolor=T["grid"], lightcolor=T["accent"], darkcolor=T["accent"])

        top = tk.Frame(root, bg=T["bg"])
        top.pack(fill="x", padx=16, pady=12)
        tk.Label(top, text=TITLE, bg=T["bg"], fg=T["accent"], font=self.big).pack(side="left")
        self.status = tk.Label(top, bg=T["bg"], fg=T["dim"], font=self.font)
        self.status.pack(side="left", padx=16)
        self.scan_btn = ttk.Button(top, text="Scan again", style="Go.TButton", command=self.start_scan)
        self.scan_btn.pack(side="right")
        self.auto = ttk.Combobox(top, values=[self.auto_text(m) for m in (0, 5, 15, 60)], state="readonly",
                                 width=17, font=self.small)
        self.auto.set(self.auto_text(self.auto_minutes()))
        self.auto.bind("<<ComboboxSelected>>", self.set_auto)
        self.auto.pack(side="right", padx=10)
        self.alert = tk.Frame(top, bg=T["bg"])
        self.alert.pack(side="right")
        self.alert_btn = ttk.Button(self.alert, style="New.TButton", command=self.next_new)
        self.known_btn = ttk.Button(self.alert, text="Mark all known", command=lambda: self.mark_known(None))
        self.bar = ttk.Progressbar(top, length=int(150 * s), maximum=1)

        side = tk.Frame(root, bg=T["panel"], width=int(330 * s))
        side.pack(side="right", fill="y")
        side.pack_propagate(False)
        box = tk.Frame(side, bg=T["panel"])
        box.pack(side="bottom", fill="x", padx=14, pady=14)
        self.info = tk.Label(box, bg=T["panel"], fg=T["text"], font=self.font, justify="left",
                             anchor="nw", wraplength=int(295 * s), text="Select a device.")
        self.info.pack(fill="x", pady=(0, 10))
        legend = tk.Frame(root, bg=T["bg"])
        legend.pack(side="bottom", fill="x", padx=16, pady=8)
        for name, text in LEGEND:
            tk.Label(legend, text="●", bg=T["bg"], fg=COLORS[name], font=self.font).pack(side="left")
            tk.Label(legend, text=text, bg=T["bg"], fg=T["dim"], font=self.small).pack(side="left", padx=(2, 12))
        tk.Label(legend, text="★ This PC    ── Wired   ┄┄ Wi-Fi (guess)", bg=T["bg"], fg=T["dim"], font=self.small).pack(side="left")
        self.show_offline = tk.BooleanVar(root, self.names.get("setting|offline", "1") == "1")
        ttk.Checkbutton(legend, text="Show offline", variable=self.show_offline,
                        command=self.toggle_offline).pack(side="right")
        choose = tk.Frame(box, bg=T["panel"])
        choose.pack(fill="x", pady=(0, 10))
        self.pickers = {}
        for col, (what, options) in enumerate((("type", TYPES), ("link", ["Wired", "Wi-Fi"]))):
            tk.Label(choose, text={"type": "Device type", "link": "Connection"}[what], bg=T["panel"],
                     fg=T["dim"], font=self.small).grid(row=0, column=col, sticky="w", padx=2)
            menu = ttk.Combobox(choose, values=["Auto"] + options, state="disabled", width=8, font=self.small)
            menu.grid(row=1, column=col, sticky="ew", padx=2)
            menu.bind("<<ComboboxSelected>>", lambda e, w=what: self.override(w))
            choose.columnconfigure(col, weight=1)
            self.pickers[what] = menu
        grid = tk.Frame(box, bg=T["panel"])
        grid.pack(fill="x")
        self.buttons = {}
        for i, (name, text, action) in enumerate((
                ("web", "Open web page", self.open_web), ("ssh", "Connect by SSH", self.open_ssh),
                ("copy", "Copy IP", self.copy_ip), ("rename", "Rename", self.rename),
                ("ports", "Check ports", self.check_ports), ("known", "Mark known", self.known_or_forget))):
            self.buttons[name] = b = ttk.Button(grid, text=text, command=action, state="disabled")
            b.grid(row=i // 2, column=i % 2, sticky="ew", padx=2, pady=2)
            grid.columnconfigure(i % 2, weight=1, uniform="actions")
        self.buttons["all"] = b = ttk.Button(grid, text="Scan all ports", command=self.scan_all, state="disabled")
        b.grid(row=3, column=0, columnspan=2, sticky="ew", padx=2, pady=2)
        search = tk.Frame(side, bg=T["panel"])
        search.pack(side="top", fill="x", padx=14, pady=(12, 6))
        tk.Label(search, text="Search", bg=T["panel"], fg=T["dim"], font=self.small).pack(side="left", padx=(0, 6))
        self.search_var = tk.StringVar(root)
        self.search_var.trace_add("write", lambda *a: self.fill())
        ttk.Entry(search, textvariable=self.search_var, font=self.small).pack(side="left", fill="x", expand=True)
        self.list = ttk.Treeview(side, columns=("name", "ip"), show="headings", selectmode="browse")
        self.list.heading("name", text="Device", anchor="w")
        self.list.heading("ip", text="Address", anchor="w")
        self.list.column("name", width=int(190 * s))
        self.list.column("ip", width=int(120 * s))
        for name, color in COLORS.items():
            self.list.tag_configure(name, foreground=color if name != "checking" else T["dim"])
        self.list.tag_configure("offline", foreground=T["dim"])
        self.list.tag_configure("new", background=T["grid"])
        self.list.pack(fill="both", expand=True)
        self.list.bind("<<TreeviewSelect>>", lambda e: self.select(next(iter(self.list.selection()), None)))

        self.canvas = tk.Canvas(root, bg=T["bg"], highlightthickness=0)
        scroll = ttk.Scrollbar(root, orient="vertical", command=self.canvas.yview)
        scroll.pack(side="right", fill="y")
        self.canvas.configure(yscrollcommand=scroll.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.canvas.bind("<MouseWheel>", lambda e: self.wheel(-1 if e.delta > 0 else 1))
        self.canvas.bind("<Button-4>", lambda e: self.wheel(-1))  # Linux
        self.canvas.bind("<Button-5>", lambda e: self.wheel(1))
        self.canvas.bind("<Configure>", lambda e: self.draw())
        self.canvas.tag_bind("node", "<Button-1>", self.click)
        self.canvas.tag_bind("node", "<Enter>", lambda e: self.canvas.configure(cursor="hand2"))
        self.canvas.tag_bind("node", "<Leave>", lambda e: self.canvas.configure(cursor=""))
        root.bind("<F5>", lambda e: self.start_scan())
        root.after(50, self.poll)
        root.after(5000, self.tick)
        self.start_scan()

    # ---- background work: threads only talk to the window through self.events
    def poll(self):
        while True:
            try:
                kind, data = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == "progress":
                self.bar["value"] = data
            elif kind == "scan":
                self.scanned(*data)
            elif kind == "done":
                self.finish(self.summary())
            elif kind == "error":
                self.last_scan = time.time()  # wait a full interval before trying again
                self.finish(data)
            elif kind == "full":
                self.full_progress(*data)
            elif kind == "ports":
                self.ports[data[0]] = data[1]
                if self.busy:
                    self.bar["value"] = sum(p is not None for p in self.ports.values()) / len(self.ports)
                self.fill()
        self.root.after(50, self.poll)

    def scanned(self, net, found, recheck):
        """A scan finished: update the history, raise alerts, then check ports."""
        self.net, now = net, time.time()
        self.known = self.history.setdefault(network_key(self.history, found), {})
        fresh = remember(self.known, found, now)
        self.last_scan = now
        online = {d["id"] for d in found}
        self.devices = sorted((dict(e, online=i in online) for i, e in self.known.items()),
                              key=lambda d: (not d["online"], ipaddress.ip_address(d["ip"])))
        self.save_history()
        old = {} if recheck else self.ports
        self.ports = {i: old.get(i) for i in online}
        todo = [(d["id"], d["ip"]) for d in found if self.ports[d["id"]] is None]
        self.status["text"] = f"{self.summary()}   ·   checking ports..."
        self.bar["value"] = 0
        self.fill()
        if fresh:
            self.root.bell()

        def work():
            with ThreadPoolExecutor(8) as pool:
                list(pool.map(lambda x: self.events.put(("ports", (x[0], open_ports(x[1])))), todo))
            self.events.put(("done", None))
        threading.Thread(target=work, daemon=True).start()

    def save_history(self):
        try:
            save_json(HISTORY_FILE, self.history)
        except OSError as e:
            self.status["text"] = f"Could not save the history: {e}"

    def summary(self):
        online = sum(d["online"] for d in self.devices)
        return f"{self.net}   ·   {online} online, {len(self.devices) - online} offline"

    # ---- automatic scans and alerts
    def auto_minutes(self):
        try:
            return int(self.names.get("setting|auto", AUTO_SCAN))
        except ValueError:
            return AUTO_SCAN

    def auto_text(self, minutes):
        return f"Scan every {minutes} min" if minutes else "Auto-scan off"

    def set_auto(self, event):
        digits = re.sub(r"\D", "", self.auto.get())
        self.names["setting|auto"] = digits or "0"
        self.auto.selection_clear()
        self.save()

    def tick(self):
        minutes = self.auto_minutes()
        if minutes and not self.busy and time.time() - self.last_scan >= minutes * 60:
            self.start_scan(recheck=False)
        self.root.after(5000, self.tick)

    def refresh_alert(self):
        n = sum(d["new"] for d in self.devices)
        self.root.title(f"({n} new) {TITLE}" if n else TITLE)
        self.alert_btn.pack_forget()
        self.known_btn.pack_forget()
        if n:
            self.alert_btn["text"] = f"{n} new device{'s' if n > 1 else ''}"
            self.alert_btn.pack(side="left", padx=4)
            self.known_btn.pack(side="left")

    def next_new(self):
        ids = [d["id"] for d in self.devices if d["new"]]
        if ids:
            if not all(d["online"] for d in self.devices if d["new"]):
                self.show_offline.set(True)
                self.fill()
            self.select(ids[(ids.index(self.selected) + 1) % len(ids) if self.selected in ids else 0])

    def mark_known(self, ident):
        for d in self.devices:
            if ident in (None, d["id"]):
                d["new"] = self.known[d["id"]]["new"] = False
        self.save_history()
        self.fill()

    def known_or_forget(self):
        d = self.current()
        if d["new"]:
            self.mark_known(d["id"])
        elif not d["online"]:
            self.known.pop(d["id"], None)
            self.devices.remove(d)
            self.save_history()
            self.status["text"] = self.summary()
            self.fill()

    def toggle_offline(self):
        self.names["setting|offline"] = "1" if self.show_offline.get() else "0"
        self.save()
        self.fill()

    def finish(self, text):
        self.busy = False
        self.bar.pack_forget()
        self.scan_btn["state"] = "normal"
        self.status["text"] = text

    def start_scan(self, recheck=True):
        """recheck=False (automatic scans) only checks ports of devices that just appeared."""
        if self.busy:
            return
        self.busy = True
        self.scan_btn["state"] = "disabled"
        self.status["text"] = "Scanning your network..."
        self.bar["value"] = 0
        self.bar.pack(side="right", padx=12)

        def work():
            try:
                net, found = scan(lambda f: self.events.put(("progress", f)))
                self.events.put(("scan", (net, found, recheck)))
            except Exception as e:  # show any failure in the window
                self.events.put(("error", str(e)))
        threading.Thread(target=work, daemon=True).start()

    # ---- quick actions
    def check_ports(self):
        d = self.current()
        ident, ip = d["id"], d["ip"]
        self.ports[ident] = None  # None means "checking"
        self.fill()
        threading.Thread(target=lambda: self.events.put(("ports", (ident, open_ports(ip)))), daemon=True).start()

    def scan_all(self):
        """Try all 65,535 ports on the selected device, listing them in their own window."""
        if self.full:  # one at a time: bring the running one to the front
            self.full["window"].lift()
            return
        d = self.current()
        tk, ttk, T, s = self.tk, self.ttk, THEME, self.px
        window = tk.Toplevel(self.root, bg=T["bg"])
        window.title(f"All ports - {self.label(d)} ({d['ip']})")
        window.geometry(f"{int(380 * s)}x{int(460 * s)}")
        note = tk.Label(window, bg=T["bg"], fg=T["text"], font=self.font, anchor="w", justify="left",
                        text=f"Scanning {d['ip']}. This can take a few minutes.", wraplength=int(350 * s))
        note.pack(fill="x", padx=14, pady=(12, 6))
        bar = ttk.Progressbar(window, maximum=65535)
        bar.pack(fill="x", padx=14)
        buttons = tk.Frame(window, bg=T["bg"])
        buttons.pack(side="bottom", fill="x", padx=14, pady=12)
        table = ttk.Treeview(window, columns=("port", "name"), show="headings", selectmode="browse")
        table.heading("port", text="Open port", anchor="w")
        table.heading("name", text="Usually", anchor="w")
        table.column("port", width=int(100 * s), stretch=False)
        table.pack(fill="both", expand=True, padx=14, pady=(10, 0))
        scan = {"window": window, "note": note, "bar": bar, "table": table, "ident": d["id"], "ip": d["ip"],
                "stop": threading.Event(), "found": [], "over": False}
        scan["button"] = ttk.Button(buttons, text="Stop", command=scan["stop"].set)
        scan["button"].pack(side="right")

        def copy():
            self.root.clipboard_clear()
            self.root.clipboard_append(", ".join(map(str, scan["found"])))
        ttk.Button(buttons, text="Copy list", command=copy).pack(side="right", padx=8)

        def close():
            scan["stop"].set()
            self.full = None
            window.destroy()
        window.protocol("WM_DELETE_WINDOW", close)
        self.full = scan

        def work():
            def progress(done, found):
                self.events.put(("full", (scan, done, found, False)))
            found = scan_all_ports(scan["ip"], progress, scan["stop"])
            self.events.put(("full", (scan, None, found, True)))
        threading.Thread(target=work, daemon=True).start()

    def full_progress(self, scan, done, found, over):
        if scan is not self.full:  # its window was closed
            return
        if done is not None:
            scan["done"] = done
            scan["bar"]["value"] = done
        for port in found:
            if port not in scan["found"]:
                scan["found"].append(port)
                scan["found"].sort()
                scan["table"].insert("", scan["found"].index(port), values=(port, port_name(port)))
        count = f"{len(scan['found'])} open port{'' if len(scan['found']) == 1 else 's'}"
        tried = f"{scan.get('done', 0):,} of 65,535"
        if not over:
            scan["note"]["text"] = f"Scanning {scan['ip']}: {tried} tried, {count}."
            return
        stopped = scan["stop"].is_set()
        scan["note"]["text"] = (f"Stopped after {tried}. {count}." if stopped
                                else f"Done. {count} on {scan['ip']}.")
        scan["button"].configure(text="Close", command=lambda: self.close_full(scan))
        ident = scan["ident"]
        if scan["found"] and ident in self.ports:  # show them on the map and in the side panel too
            self.ports[ident] = sorted(set(self.ports[ident] or []) | set(scan["found"]))
            self.fill()

    def close_full(self, scan):
        if self.full is scan:
            self.full = None
        scan["window"].destroy()

    def web_address(self, d):
        ports = self.ports.get(d["id"]) or []
        port = next((p for p in WEB_PORTS if p in ports), None)
        return port and f"{'https' if port in (443, 8443) else 'http'}://{d['ip']}:{port}/" + (
            "web" if port == 32400 else "")

    def open_web(self):
        webbrowser.open(self.web_address(self.current()))

    def text_size(self, step):
        """Make all text larger or smaller by some percent (None: back to normal) and remember it."""
        try:
            size = int(self.names.get("setting|text", 100))
        except (TypeError, ValueError):
            size = 100
        size = 100 if step is None else max(60, min(200, size + step))
        for font, normal in self.fonts:
            font.configure(size=max(5, round(normal * size / 100)))
        self.style.configure("Treeview", rowheight=int(25 * self.px * size / 100))
        if step != 0:
            self.names["setting|text"] = str(size)
            self.save()

    def open_ssh(self):
        d = self.current()
        user = self.dialog.askstring("Connect by SSH", f"User name on {self.label(d)} ({d['ip']}):",
                                     initialvalue=self.names.get("ssh|" + self.key(d), ""), parent=self.root)
        if user is None:
            return
        try:
            command = ssh_command(d["ip"], user.strip())
            subprocess.Popen(command, **({"creationflags": 0x10} if WINDOWS else {}))  # 0x10: new console
        except (OSError, ValueError) as e:
            self.status["text"] = f"Could not start SSH: {e}"
            return
        self.names["ssh|" + self.key(d)] = user.strip()
        self.save()

    def copy_ip(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.current()["ip"])
        self.status["text"] = f"Copied {self.current()['ip']}"

    # ---- display
    def key(self, d):
        return d["ip"] if d["id"] == "self" else d["id"]

    def label(self, d):
        """Primary label: a manual rename, else a friendly brand/type name.
        The real host name is shown in the details panel instead."""
        return display_name(d, self.names.get(self.key(d), ""), self.kind_of(d))

    def kind_of(self, d):
        if d["kind"] == "router":
            return "Router"
        return self.names.get("type|" + self.key(d)) or guess_type(d, self.ports.get(d["id"]))

    def is_wifi(self, d):
        chosen = self.names.get("link|" + self.key(d))
        if chosen:
            return chosen == "Wi-Fi"
        return d["wifi"] if d.get("wifi") is not None else self.kind_of(d) in WIFI_TYPES

    def override(self, what):
        """Save the type or connection picked in the side panel."""
        value, key = self.pickers[what].get(), f"{what}|{self.key(self.current())}"
        if value == "Auto":
            self.names.pop(key, None)
        else:
            self.names[key] = value
        self.save()
        self.pickers[what].selection_clear()
        self.show_info()
        self.draw()

    def save(self):
        try:
            save_json(NAMES_FILE, self.names)
        except OSError as e:
            self.status["text"] = f"Could not save: {e}"

    def current(self):
        return next((d for d in self.devices if d["id"] == self.selected), None)

    def fill(self):
        """Refresh everything that shows devices."""
        top = self.list.yview()[0]
        self.shown = [d for d in self.devices if d["online"] or self.show_offline.get()]
        self.list.delete(*self.list.get_children())
        query = self.search_var.get()
        for d in self.shown:  # the map shows every device; the list is filtered by the search box
            if not name_matches(self.label(d) + " " + self.kind_of(d), query):
                continue
            tags = [category(self.ports.get(d["id"])) if d["online"] else "offline"] + ["new"] * d["new"]
            self.list.insert("", "end", iid=d["id"], tags=tags,
                             values=(("NEW  " if d["new"] else "") + self.label(d), d["ip"] if d["online"] else "offline"))
        if self.selected not in [d["id"] for d in self.shown]:
            self.selected = None
        if self.selected and self.list.exists(self.selected):
            self.list.selection_set(self.selected)
        self.list.yview_moveto(top)
        self.refresh_alert()
        self.show_info()
        self.draw()

    def select(self, ident):
        if ident and ident != self.selected:
            self.selected = ident
            if self.list.exists(ident) and self.list.selection() != (ident,):
                self.list.selection_set(ident)
                self.list.see(ident)
            self.show_info()
            self.draw()

    def click(self, event):
        tag = next(t for t in self.canvas.gettags("current") if t.startswith("id"))
        self.select(self.shown[int(tag[2:])]["id"])

    def show_info(self):
        d = self.current()
        online = bool(d) and d["online"]
        ports = self.ports.get(d["id"]) if d else None
        usable = {"web": online and self.web_address(d), "ssh": online and 22 in (ports or ()), "copy": d,
                  "rename": d, "ports": online and ports is not None, "known": d and (d["new"] or not online),
                  "all": online}
        for name, button in self.buttons.items():
            button["state"] = "normal" if usable[name] else "disabled"
        self.buttons["known"]["text"] = "Forget" if d and not online and not d["new"] else "Mark known"
        editable = bool(d) and d["kind"] != "router"
        for what, menu in self.pickers.items():
            menu["state"] = "readonly" if editable else "disabled"
            menu.set(self.names.get(f"{what}|{self.key(d)}", "Auto") if editable else "")
        if not d:
            self.info["text"] = "Select a device."
            return
        role = "Router (gateway)" if d["kind"] == "router" else (
            f"{self.kind_of(d)}  ·  {'Wi-Fi' if self.is_wifi(d) else 'Wired'}"
            + ("  ·  this computer" if d["kind"] == "self" else ""))
        lines = [self.label(d) + ("   (NEW)" if d["new"] else ""), role, "", f"IP     {d['ip']}"]
        if d["host"]:
            lines.append(f"Host   {d['host']}")
        if d["mac"]:
            private = int(d["mac"][:2], 16) & 2
            lines.append(f"MAC  {d['mac']}" + ("  (randomised)" if private else ""))
        lines += [f"{title}: {d[k]}" for title, k in (("Maker", "vendor"), ("Model", "model"), ("Calls itself", "name"))
                  if d[k] and d[k] != self.label(d)]
        now = time.time()
        lines.append(f"First seen: {time.strftime('%d %b %Y %H:%M', time.localtime(d['first']))}")
        if not online:
            lines += [f"Offline. Last seen {ago(now - d['last'])}"]
        elif ports is None:
            lines += ["", "Checking ports..."]
        else:
            lines += ["", "Open ports: " + ports_text(ports) if ports
                      else "None of the common ports are open."]
        self.info["text"] = "\n".join(lines)

    def rename(self):
        d = self.current()
        name = self.dialog.askstring("Rename", f"Name for {d['ip']} (blank to reset):",
                                     initialvalue=self.label(d), parent=self.root)
        if name is None:
            return
        if name.strip():
            self.names[self.key(d)] = name.strip()
        else:
            self.names.pop(self.key(d), None)
        self.save()
        self.fill()

    def wheel(self, step):
        if self.canvas.yview() != (0.0, 1.0):
            self.canvas.yview_scroll(step, "units")

    def color(self, d):
        return COLORS[category(self.ports.get(d["id"]))] if d["online"] else THEME["offline"]

    def draw(self):
        """Internet and router on top, wired devices below, Wi-Fi devices on the right."""
        c, T, s = self.canvas, THEME, self.px
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        hub = next((d for d in self.shown if d["kind"] == "router"), None)
        if not hub:
            return
        others = [d for d in self.shown if d is not hub]
        wifi = [d for d in others if self.is_wifi(d)]
        wired = [d for d in others if not self.is_wifi(d)]
        cw, ch, top = 122 * s, 106 * s, 105 * s

        # Wi-Fi area: one column, or two staggered ones when there are many.
        cols = 0 if not wifi else 1 if len(wifi) * ch <= max(h, 5 * ch) else 2
        split = w - (cols * cw + 90 * s if cols else 0)  # wired area ends here
        step = ch / cols if cols else 0
        air = [(d, w - cw * (cols - i % cols - 0.5) - 8 * s, 50 * s + i * step) for i, d in enumerate(wifi)]

        # Wired area: rows of devices, each row hanging from its own cable.
        per_row = max(1, int((split - 40 * s) // cw))
        rows = [wired[i:i + per_row] for i in range(0, len(wired), per_row)]
        bus0 = top + 75 * s
        height = max([h] + [y + 80 * s for _, _, y in air] + [bus0 + len(rows) * (ch + 22 * s) + 10 * s])
        c.configure(scrollregion=(0, 0, w, height), yscrollincrement=int(40 * s))

        rx = max(split - 5 * s, 250 * s) if cols else w * 0.6
        name = hub["host"].lower()
        modem = SHOW_MODEM if SHOW_MODEM is not None else not re.search("docsis|gateway|modem", name)
        chain = [("Internet", 75 * s)] + ([("Modem", (75 * s + rx) / 2)] if modem else [])

        # Lines first, so that icons sit on top of them.
        c.create_line(chain[0][1], top, rx, top, fill=T["dim"], width=2 * s)
        for d, x, y in air:
            c.create_line(rx, top, x, y, fill=self.color(d), dash=(6, 4),
                          width=max(1, round((2 if d["id"] == self.selected else 1) * s)))
        ground, left = [], 24 * s
        for n, row in enumerate(rows):
            bus = bus0 + n * (ch + 22 * s)
            x0 = left + 10 * s + (split - left - 20 * s - len(row) * cw) / 2 if n == 0 else left + 10 * s
            xs = [x0 + (i + 0.5) * cw for i in range(len(row))]
            ends = xs + ([rx] if n == 0 else [left]) + ([left] if len(rows) > 1 else [])
            c.create_line(min(ends), bus, max(ends), bus, fill=T["dim"], width=2 * s)
            for d, x in zip(row, xs):
                on = d["id"] == self.selected
                c.create_line(x, bus, x, bus + 38 * s, fill=self.color(d), width=(3 if on else 2) * s)
                ground.append((d, x, bus + 38 * s))
        if rows:
            c.create_line(rx, top, rx, bus0, fill=T["dim"], width=2 * s)
        if len(rows) > 1:
            c.create_line(left, bus0, left, bus0 + (len(rows) - 1) * (ch + 22 * s), fill=T["dim"], width=2 * s)

        for kind, x in chain:
            self.icon(kind, x, top, 2.4 * s, T["text"], "fixed")
            c.create_text(x, top - 34 * s, text=kind + (" (assumed)" if kind == "Modem" else ""),
                          anchor="s", fill=T["text"], font=self.small)
        self.node(hub, rx, top, 2.6 * s, above=True)
        for d, x, y in air + ground:
            self.node(d, x, y, 1.8 * s)

    def icon(self, kind, x, y, u, color, tag, width=2):
        """Draw one entry of ICONS centred on x, y; u is the size of a grid step."""
        c, T, line = self.canvas, THEME, max(1, round(width * self.px))
        c.create_rectangle(x - 13 * u, y - 12 * u, x + 13 * u, y + 12 * u, fill=T["bg"], width=0, tags=tag)
        for shape, *pts in ICONS[kind]:
            if shape == "arc":
                ax, ay, r = pts
                c.create_arc(x + (ax - r) * u, y + (ay - r) * u, x + (ax + r) * u, y + (ay + r) * u,
                             start=45, extent=90, style="arc", outline=color, width=line, tags=tag)
                continue
            xy = [(x if i % 2 == 0 else y) + v * u for i, v in enumerate(pts)]
            if shape == "line":
                c.create_line(*xy, fill=color, width=line, tags=tag)
            else:
                make = c.create_rectangle if shape.lower() == "box" else c.create_oval
                solid = shape.isupper()
                make(*xy, fill=color if solid else T["panel"], outline=color, width=1 if solid else line, tags=tag)

    def node(self, d, x, y, u, above=False):
        c, T, s = self.canvas, THEME, self.px
        tag = ("node", f"id{self.shown.index(d)}")
        on = d["id"] == self.selected
        self.icon(self.kind_of(d), x, y, u, self.color(d), tag)
        if on:
            c.create_rectangle(x - 14 * u, y - 13 * u, x + 14 * u, y + 13 * u, outline=T["select"],
                               width=max(1, round(s)), tags=tag)
        name = self.label(d)
        name = ("★ " if d["kind"] == "self" else "") + (name if len(name) < 17 else name[:15] + "…")
        gap = 14 * u + 2 * s
        label = c.create_text(x, y - gap if above else y + gap, anchor="s" if above else "n", justify="center",
                              text=f"{name}\n{d['ip'] if d['online'] else ago(time.time() - d['last'])}", font=self.small, tags=tag,
                              fill=T["select"] if on else T["text"] if d["online"] else T["dim"])
        c.tag_lower(c.create_rectangle(*c.bbox(label), fill=T["bg"], width=0, tags=tag), label)
        if d["new"]:
            badge = c.create_text(x + 12 * u, y - 12 * u, text="NEW", font=self.small, fill=T["bg"], tags=tag)
            x0, y0, x1, y1 = c.bbox(badge)
            c.tag_lower(c.create_rectangle(x0 - 3 * s, y0, x1 + 3 * s, y1, fill=T["new"], width=0, tags=tag), badge)


def prepare_packaged():
    """Small differences between the standalone app and running with Python."""
    if WINDOWS and len(sys.argv) > 1 and sys.stdout is None:
        import ctypes  # a windowed program has no console: borrow the terminal's
        if ctypes.windll.kernel32.AttachConsole(-1):
            sys.stdout = sys.stderr = open("CONOUT$", "w", encoding="utf-8", buffering=1)
    if sys.platform.startswith("linux"):  # programs we start must use the system's libraries
        original = os.environ.pop("LD_LIBRARY_PATH_ORIG", None)
        os.environ.pop("LD_LIBRARY_PATH", None)
        if original:
            os.environ["LD_LIBRARY_PATH"] = original


def main():
    if PACKAGED:
        prepare_packaged()
    if "--update-vendors" in sys.argv:
        try:
            print(f"Saved {update_vendors()} manufacturers to {VENDORS_FILE}")
        except (OSError, RuntimeError) as e:
            sys.exit(f"Could not update the manufacturer list: {e}")
        return
    if "--cli" in sys.argv:
        try:
            net, devices = scan()
        except RuntimeError as e:
            sys.exit(str(e))
        print(f"Network {net} - {len(devices)} devices")
        for d in devices:
            print(f"{d['ip']:<16}{d['mac'] or '-':<19}{'Router' if d['kind'] == 'router' else guess_type(d, ()):<14}{d['host'] or d['name']:<26}{d['vendor']}")
        return
    try:
        app = App()
    except ImportError:
        sys.exit("tkinter is missing. Debian/Ubuntu: sudo apt install python3-tk   "
                 "Fedora: sudo dnf install python3-tkinter   macOS Homebrew: brew install python-tk")
    app.root.mainloop()


if __name__ == "__main__":
    main()
