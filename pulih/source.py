"""Akses hanya-baca ke sumber bukti: image raw, raw terpecah, E01, atau block device."""
import bisect
import glob
import hashlib
import os
import re
import stat
import sys
import threading

CHUNK = 4 * 1024 * 1024

# \\.\PhysicalDriveN atau \\.\X: (Windows device path). Windows tidak punya
# konsep block device di CRT stat(), jadi S_ISBLK selalu False di sana -
# device terdeteksi lewat bentuk pathnya saja.
_WIN_DEVICE_RE = re.compile(r"^\\\\\.\\")


class SourceError(Exception):
    pass


class RawSource:
    """Satu file/device atau beberapa segmen (.001, .002, ...). Dibuka dengan O_RDONLY."""

    def __init__(self, path, log=None, size_hint=None):
        self.path = path
        self.log = log or (lambda *a: None)
        self.bad = []  # (offset, panjang) yang gagal dibaca dan diisi nol
        self._segs = []
        self.is_device = False
        self._lock = threading.Lock()
        self.size = 0
        self.files = _segments(path)
        for p in self.files:
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_BINARY", 0))
            st = os.fstat(fd)
            win_device = sys.platform == "win32" and bool(_WIN_DEVICE_RE.match(p))
            if stat.S_ISBLK(st.st_mode) or win_device:
                self.is_device = True
            elif not stat.S_ISREG(st.st_mode):
                os.close(fd)
                raise SourceError(f"{p} bukan file image atau block device")
            try:
                n = os.lseek(fd, 0, os.SEEK_END)
            except OSError:
                n = 0
            if not n and win_device and size_hint:
                # SEEK_END gagal/mengembalikan 0 pada sebagian handle physical
                # disk Windows (bukan error yang bisa dipakai os.lseek); pakai
                # ukuran yang sudah diketahui lewat WMI (lihat pulih/devices.py).
                n = int(size_hint)
            self._segs.append((self.size, n, fd))
            self.size += n
        if not self.size:
            raise SourceError(f"{path} kosong atau ukurannya tidak dapat dibaca")
        self.kind = "device" if self.is_device else ("raw-split" if len(self.files) > 1 else "raw")
        self.stored_hashes = {}

    def read(self, off, n):
        if off < 0 or off >= self.size or n <= 0:
            return b""
        n = min(n, self.size - off)
        out = []
        for start, length, fd in self._segs:
            if off >= start + length or off + n <= start:
                continue
            a = max(off, start)
            b = min(off + n, start + length)
            out.append(self._read_seg(fd, a - start, b - a, start))
        return b"".join(out)

    def _pread(self, fd, off, n):
        if hasattr(os, "pread"):
            return os.pread(fd, n, off)
        with self._lock:
            os.lseek(fd, off, os.SEEK_SET)
            return os.read(fd, n)

    def _read_seg(self, fd, off, n, base):
        buf = bytearray()
        while len(buf) < n:
            try:
                d = self._pread(fd, off + len(buf), n - len(buf))
            except OSError as e:
                pos = off + len(buf)
                step = min(512 - pos % 512, n - len(buf))
                try:
                    d = self._pread(fd, pos, step)
                    if not d:
                        raise OSError("EOF")
                except OSError:
                    self._mark_bad(base + pos, step, e)
                    d = bytes(step)
            if not d:  # sumber menyusut saat dibaca
                raise SourceError(f"Sumber berakhir lebih awal pada offset {base + off + len(buf)}")
            buf += d
        return bytes(buf)

    def _mark_bad(self, off, n, err):
        if any(a <= off < a + ln for a, ln in self.bad):
            return
        if self.bad and sum(self.bad[-1]) == off:
            self.bad[-1] = (self.bad[-1][0], self.bad[-1][1] + n)
        else:
            self.bad.append((off, n))
            self.log(f"SEKTOR RUSAK mulai offset {off}: {err}; diisi nol")

    def close(self):
        for _, _, fd in self._segs:
            os.close(fd)
        self._segs = []


class EwfSource:
    """Image EnCase E01/Ex01 lewat libewf."""

    kind = "ewf"
    is_device = False

    def __init__(self, path, log=None):
        try:
            import pyewf
        except ImportError:
            raise SourceError("Image E01 memerlukan libewf: pip install libewf-python")
        self.path = path
        self.bad = []
        self.files = list(pyewf.glob(path))
        self._h = pyewf.handle()
        self._h.open(self.files)
        self.size = self._h.get_media_size()
        self.stored_hashes = {k.lower(): v.lower() for k, v in (self._h.get_hash_values() or {}).items()
                              if k.lower() in ("md5", "sha1", "sha256")}

    def read(self, off, n):
        if off < 0 or off >= self.size or n <= 0:
            return b""
        n = min(n, self.size - off)
        out = bytearray()
        while len(out) < n:
            d = self._h.read_buffer_at_offset(n - len(out), off + len(out))
            if not d:
                raise SourceError(f"Gagal membaca E01 pada offset {off + len(out)}")
            out += d
        return bytes(out)

    def close(self):
        self._h.close()


class ExtentSource:
    """Menyambung beberapa rentang fisik menjadi satu aliran virtual (mis. ruang tak teralokasi)."""

    def __init__(self, base, extents):
        self.base = base
        self.ext = [(s, e) for s, e in extents if e > s]
        self.starts = []
        self.size = 0
        for s, e in self.ext:
            self.starts.append(self.size)
            self.size += e - s

    def segments(self, off, n):
        """Rentang fisik (offset, panjang) untuk rentang virtual."""
        out = []
        n = min(n, self.size - off)
        i = bisect.bisect_right(self.starts, off) - 1
        while n > 0:
            s, e = self.ext[i]
            d = off - self.starts[i]
            take = min(n, e - s - d)
            out.append((s + d, take))
            off += take
            n -= take
            i += 1
        return out

    def read(self, off, n):
        if off < 0 or off >= self.size or n <= 0:
            return b""
        return b"".join(self.base.read(o, k) for o, k in self.segments(off, n))


def _segments(path):
    m = re.search(r"\.(0+1)$", path)
    if not m:
        return [path]
    stem, width, files, i = path[: m.start()], len(m.group(1)), [], 1
    while os.path.exists(p := f"{stem}.{i:0{width}d}"):
        files.append(p)
        i += 1
    others = [p for p in glob.glob(glob.escape(stem) + ".*")
              if re.fullmatch(r"\.\d{%d}" % width, p[len(stem):]) and p not in files]
    others = [p for p in others if int(p.rsplit(".", 1)[1]) > i]
    if others:
        raise SourceError(f"Segmen {stem}.{i:0{width}d} hilang padahal ada segmen sesudahnya")
    return files


def open_source(path, log=None, size_hint=None):
    win_device = sys.platform == "win32" and bool(_WIN_DEVICE_RE.match(path))
    if not win_device:
        # os.path.exists()/isdir() memakai stat(), yang tidak bisa dipakai
        # pada path device mentah Windows (\\.\PhysicalDriveN) - lewati untuk itu.
        if not os.path.exists(path):
            raise SourceError(f"Sumber tidak ditemukan: {path}")
        if os.path.isdir(path):
            raise SourceError("Sumber harus berupa image atau device, bukan folder")
    with open(path, "rb") as f:
        magic = f.read(8)
    if magic[:3] in (b"EVF", b"LVF") or magic[:4] == b"EVF2":
        return EwfSource(path, log)
    return RawSource(path, log, size_hint=size_hint)


def hash_source(src, progress=None):
    hs = {"md5": hashlib.md5(usedforsecurity=False), "sha256": hashlib.sha256()}
    if "sha1" in src.stored_hashes:
        hs["sha1"] = hashlib.sha1(usedforsecurity=False)
    off = 0
    while off < src.size:
        d = src.read(off, CHUNK)
        for h in hs.values():
            h.update(d)
        off += len(d)
        if progress:
            progress(off, src.size)
    return {k: h.hexdigest() for k, h in hs.items()}
