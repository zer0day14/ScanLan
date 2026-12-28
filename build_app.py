#!/usr/bin/env python3
"""Package scanlan.py as a standalone app for the system this runs on.

    python build_app.py

Windows makes ScanLan.exe, macOS makes ScanLan.app and Linux makes ScanLan, next
to this file. Building needs Python and an internet connection (it fetches
PyInstaller into a temporary folder). The finished app needs neither.
"""
import importlib.util
import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import venv
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def icon_png(size=256):
    """Draw the icon: a router dot joined to three devices, on a dark tile."""
    def near_line(x, y, x1, y1):
        t = max(0, min(1, ((x - .5) * (x1 - .5) + (y - .5) * (y1 - .5)) / ((x1 - .5) ** 2 + (y1 - .5) ** 2)))
        return math.hypot(x - .5 - t * (x1 - .5), y - .5 - t * (y1 - .5))
    nodes = [(.5, .18, (255, 92, 92)), (.22, .74, (77, 163, 255)), (.78, .74, (255, 210, 74))]
    rows = bytearray()
    for j in range(size):
        rows.append(0)
        for i in range(size):
            x, y = (i + .5) / size, (j + .5) / size
            corner = math.hypot(max(abs(x - .5) - .3, 0), max(abs(y - .5) - .3, 0))
            color, alpha = (18, 25, 34), max(0, min(1, (.2 - corner) * size))
            if any(near_line(x, y, nx, ny) < .018 for nx, ny, _ in nodes):
                color = (123, 143, 163)
            for nx, ny, c in nodes + [(.5, .5, (215, 227, 238))]:
                if math.hypot(x - nx, y - ny) < .105:
                    color = c
            rows += bytes((*color, round(alpha * 255)))

    def chunk(tag, data):
        return struct.pack(">L", len(data)) + tag + data + struct.pack(">L", zlib.crc32(tag + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">LLBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(rows), 9)) + chunk(b"IEND", b""))


def icon_ico():
    images = [(n, icon_png(n)) for n in (16, 32, 48, 256)]
    head, offset = struct.pack("<3H", 0, 1, len(images)), 6 + 16 * len(images)
    for n, data in images:
        head += struct.pack("<4B2H2L", n % 256, n % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    return head + b"".join(data for _, data in images)


def main():
    work = Path(tempfile.mkdtemp(prefix="scanlan-build-"))
    try:
        python = sys.executable
        if not importlib.util.find_spec("PyInstaller"):
            print("Fetching PyInstaller...")
            venv.create(work / "env", with_pip=True)
            python = str(work / "env" / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
            subprocess.run([python, "-m", "pip", "install", "-q", "pyinstaller"], check=True)
        mac = sys.platform == "darwin"
        command = [python, "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN", "--windowed",
                   "--onedir" if mac else "--onefile", "--name", "ScanLan", "--distpath", str(work / "dist"),
                   "--workpath", str(work / "build"), "--specpath", str(work)]
        if (HERE / "scanlan_vendors.txt").exists():
            command += ["--add-data", f"{HERE / 'scanlan_vendors.txt'}{os.pathsep}."]
        if os.name == "nt":
            (work / "icon.ico").write_bytes(icon_ico())
            command += ["--icon", str(work / "icon.ico")]
        print("Building...")
        subprocess.run(command + [str(HERE / "scanlan.py")], check=True, cwd=work)
        name = "ScanLan.exe" if os.name == "nt" else "ScanLan.app" if mac else "ScanLan"
        target = HERE / name
        if mac:
            shutil.rmtree(target, ignore_errors=True)
            shutil.copytree(work / "dist" / name, target, symlinks=True)
        else:
            shutil.copy2(work / "dist" / name, target)
        print(f"Done: {target}")
    except PermissionError as e:
        sys.exit(f"Could not write the app. Close ScanLan if it is running, then try again. ({e})")
    except subprocess.CalledProcessError:
        sys.exit("The build failed. The messages above say why.")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
