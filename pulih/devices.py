"""Deteksi perangkat penyimpanan yang tersambung (USB flashdisk, HDD, SSD, dsb).

Hanya membaca daftar perangkat (lewat WMI di Windows, lsblk di Linux) - tidak
membuka atau menyentuh isi perangkat sama sekali. Dipakai GUI untuk mengisi
daftar "perangkat terhubung" agar pengguna tinggal memilih, bukan mengetik
path device secara manual.
"""
import json
import subprocess
import sys


class Device:
    def __init__(self, path, model="", size=0, interface="", removable=False):
        self.path = path
        self.model = model
        self.size = size
        self.interface = interface
        self.removable = removable

    def as_dict(self):
        return {
            "path": self.path, "model": self.model, "size": self.size,
            "interface": self.interface, "removable": self.removable,
        }


def list_devices():
    """Daftar perangkat disk fisik yang tersambung saat ini. Selalu hanya-baca."""
    try:
        if sys.platform == "win32":
            return _list_windows()
        if sys.platform.startswith("linux"):
            return _list_linux()
    except Exception:
        return []
    return []


def _list_windows():
    # Get-CimInstance tidak memuat driver tambahan dan tidak mengubah apa pun;
    # hanya membaca metadata yang sudah dikumpulkan Windows sendiri.
    ps = (
        "Get-CimInstance Win32_DiskDrive | "
        "Select-Object DeviceID,Model,Size,InterfaceType,MediaType | "
        "ConvertTo-Json -Compress"
    )
    out = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
        capture_output=True, text=True, timeout=10,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if out.returncode != 0 or not out.stdout.strip():
        return []
    data = json.loads(out.stdout)
    if isinstance(data, dict):
        data = [data]
    devs = []
    for d in data:
        iface = (d.get("InterfaceType") or "").upper()
        media = (d.get("MediaType") or "")
        removable = iface == "USB" or "removable" in media.lower()
        devs.append(Device(
            path=d.get("DeviceID") or "", model=(d.get("Model") or "").strip(),
            size=int(d.get("Size") or 0), interface=iface or "?", removable=removable,
        ).as_dict())
    return devs


def _list_linux():
    out = subprocess.run(
        ["lsblk", "-dJ", "-o", "NAME,SIZE,MODEL,TRAN,RM,TYPE", "-b"],
        capture_output=True, text=True, timeout=10,
    )
    if out.returncode != 0 or not out.stdout.strip():
        return []
    data = json.loads(out.stdout)
    devs = []
    for d in data.get("blockdevices", []):
        if d.get("type") != "disk":
            continue
        tran = (d.get("tran") or "").upper()
        devs.append(Device(
            path="/dev/" + d["name"], model=(d.get("model") or "").strip(),
            size=int(d.get("size") or 0), interface=tran or "?",
            removable=bool(int(d.get("rm") or 0)) or tran == "USB",
        ).as_dict())
    return devs
