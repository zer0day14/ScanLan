# ScanLan

A visual map of the local network your computer is connected to. ScanLan
discovers the devices on your LAN and draws them as a star topology around your
router — internet at the top, wired devices below, Wi‑Fi devices fanned out to
the side — and colour-codes each one by the ports it has open.

![ScanLan screenshot](docs/screenshot.png)

*(Screenshot uses example devices; names and addresses are placeholders.)*

Runs on **Windows, macOS and Linux** with **Python 3.8+** and the standard
library only (`tkinter` for the GUI). No third-party packages required.

> ScanLan only looks at the local private network you are connected to. Use it
> on networks you own or have permission to scan.

## Features

- **Live network map** — devices laid out around your router, wired vs. Wi‑Fi.
- **Colour-coded by open ports:**
  - red — SSH open (only)
  - light red — SSH plus other ports open
  - white — other ports open, no SSH
  - grey — nothing obvious open
- **Scan all ports** — try all 65,535 TCP ports on one device.
- **Text size** — Ctrl with +, - or 0, remembered between runs.
- **Device identification** — manufacturer lookup from MAC (OUI), plus mDNS and
  SSDP/UPnP names and device types where available.
- **History & alerts** — remembers devices it has seen and flags new ones.
- **Quick actions** — open a device's web page, SSH to it, or copy its IP.

## Running from source

```sh
python scanlan.py              # open the window
python scanlan.py --cli        # print the device list as text
python scanlan.py --update-vendors   # refresh the manufacturer list
```

`scanlan_vendors.txt` is the manufacturer (OUI) list used for device
identification. A copy is included; `--update-vendors` re-downloads the latest
from Wireshark's published data (please run it at most once a week, as its
publisher asks).

## Standalone builds

`build_app.py` packages ScanLan into a standalone executable with PyInstaller so
it can run without a Python install:

```sh
python build_app.py
```

This produces `ScanLan.exe` on Windows, a `.app` on macOS, or a Linux binary.
Prebuilt binaries are not committed to the repository; grab them from the
Releases page (or build your own).

## License

MIT — see [LICENSE](LICENSE).
