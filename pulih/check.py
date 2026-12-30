"""Uji keutuhan isi: setiap file hasil dibuka dengan decoder formatnya.

Dijalankan di proses terpisah, karena file bukti yang rusak atau jahat dapat membuat decoder macet atau crash.
Hasil: (persen, bukti, catatan)
  persen  bagian isi yang lolos uji, atau None bila tidak dapat dihitung
  bukti   checksum | decoder | struktur | tidak ada
"""
import multiprocessing as mp
import os
import struct
import zipfile
import zlib

from . import formats

MB = 1024 * 1024
STRONG = ("checksum", "decoder")


class _File:
    def __init__(self, path):
        self.f = open(path, "rb")
        self.size = os.path.getsize(path)

    def read(self, off, n):
        if off < 0 or off >= self.size or n <= 0:
            return b""
        self.f.seek(off)
        return self.f.read(n)


def jpeg_ok(data):
    """None bila seluruh gambar terdekode tanpa satu pun peringatan, selain itu pesan galat."""
    import simplejpeg
    try:
        cs = simplejpeg.decode_jpeg_header(data)[2]
        # Skala 1/8 tetap membaca seluruh data Huffman, tetapi jauh lebih cepat.
        simplejpeg.decode_jpeg(data, colorspace="CMYK" if cs in ("CMYK", "YCCK") else "GRAY" if cs in ("GRAY", "Gray") else "RGB",
                               min_height=1, min_width=1, min_factor=8, strict=True)
    except ValueError as e:
        return str(e)
    return None


def _jpg(p):
    with open(p, "rb") as f:
        e = jpeg_ok(f.read())
    return (None, "decoder", e) if e else (100, "decoder", "")


def _png(p):
    r = _File(p)
    f = formats.png(r, 0, formats.Ctx({}, r.size))
    if f and f.confidence == "verified":
        return 100, "checksum", ""
    return (int(f.size * 100 / r.size) if f else 0), "checksum", f.note if f else "struktur PNG rusak"


def _pillow(p):
    from PIL import Image, ImageSequence
    with Image.open(p) as im:
        for fr in ImageSequence.Iterator(im):
            fr.load()
        if im.format == "GIF":
            return 100, "decoder", ""
    return 100, "struktur", "terbuka penuh, tetapi formatnya tidak mendeteksi semua kerusakan"


def _zip(p):
    ok = bad = 0
    first = ""
    with zipfile.ZipFile(p) as z:
        for i in z.infolist():
            if i.flag_bits & 1:
                return None, "struktur", "arsip berpassword, isi tidak diuji"
            try:
                with z.open(i) as m:
                    while m.read(MB):
                        pass
                ok += i.compress_size + 1
            except NotImplementedError:
                return None, "struktur", "metode kompresi tidak didukung"
            except (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError) as e:
                bad += i.compress_size + 1
                first = first or f"rusak: {i.filename!r} ({e})"[:200]
    return (min(99.9, round(ok * 100 / (ok + bad), 1)) if bad else 100), "checksum", first


def _pdf(p):
    import pikepdf
    images = streams = 0
    try:
        with pikepdf.open(p, attempt_recovery=False, suppress_warnings=True) as d:
            for o in d.objects:
                if not isinstance(o, pikepdf.Stream):
                    continue
                streams += 1
                flt = o.get("/Filter")
                names = [str(x) for x in flt] if isinstance(flt, pikepdf.Array) else [str(flt)] if flt is not None else []
                if names == ["/DCTDecode"]:
                    images += 1
                    if e := jpeg_ok(o.read_raw_bytes()):
                        return None, "decoder", f"gambar di PDF rusak: {e}"
                elif not set(names) & {"/DCTDecode", "/JPXDecode", "/JBIG2Decode", "/CCITTFaxDecode"}:
                    o.read_bytes()
            w = d.get_warnings()
            if w:
                return None, "decoder", str(w[0]).replace(p, "file")[:200]
    except pikepdf.PasswordError:
        return None, "struktur", "PDF berpassword, isi tidak diuji"
    except pikepdf.PdfError as e:
        return None, "decoder", str(e).replace(p, "file")[:200]
    return (100, "decoder", "") if streams else (100, "struktur", "tidak ada stream untuk diuji")


def _av(p):
    import av
    av.logging.set_level(av.logging.ERROR)
    with av.logging.Capture() as logs:
        persen, bukti, note = _av_decode(p)
    if logs and persen == 100:  # decoder menutupi kerusakan tanpa melempar galat
        return None, bukti, f"decoder melaporkan: {logs[0][2].strip()}"[:200]
    return persen, bukti, note


def _av_decode(p):
    import av
    n = bad = 0
    note, soft = "", False
    with av.open(p, options={"err_detect": "explode"}) as c:
        streams = [s for s in c.streams if s.type in ("video", "audio")]
        if not streams:
            return None, "struktur", "tidak ada stream video/audio"
        soft = all((s.codec_context.name or "").startswith("pcm_") for s in streams)
        for s in streams:
            s.codec_context.options = {"err_detect": "crccheck+bitstream+buffer+careful+explode"}
            s.codec_context.thread_count = 1
        want = sum(s.frames for s in streams)
        for pkt in c.demux(streams):
            try:
                if any(getattr(f, "is_corrupt", False) for f in pkt.decode()):
                    bad += 1
                    note = note or "decoder menandai frame rusak"
            except av.FFmpegError as e:
                bad += 1
                note = note or str(e)[:150]
            if pkt.size:
                n += 1
    if not n:
        return 0, "decoder", "tidak ada frame terbaca"
    if want > n:
        bad += want - n
        note = note or f"{want - n} frame hilang"
        n = want
    if bad:
        return min(99.9, round((n - min(bad, n)) * 100 / n, 1)), "decoder", note
    return (100, "struktur", "audio PCM tidak punya pendeteksi kerusakan") if soft else (100, "decoder", "")


def _sqlite(p):
    import sqlite3
    from pathlib import Path
    c = sqlite3.connect(Path(p).resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        r = c.execute("pragma integrity_check(3)").fetchall()
    except sqlite3.DatabaseError as e:
        return None, "struktur", str(e)
    finally:
        c.close()
    if r == [("ok",)]:
        return 100, "struktur", "integrity_check ok; isi teks tidak punya checksum"
    return None, "struktur", str(r[0][0])[:200]


def _ole(p):
    import olefile
    with olefile.OleFileIO(p, raise_defects=olefile.DEFECT_INCORRECT) as o:
        for s in o.listdir():
            o.openstream(s).read()
    return 100, "struktur", "semua stream terbaca; isi tidak punya checksum"


def _evtx(p):
    r = _File(p)
    n = struct.unpack("<H", r.read(42, 2))[0]
    ok = 0
    for i in range(n):
        c = r.read(4096 + i * 65536, 65536)
        if len(c) == 65536 and c[:8] == b"ElfChnk\0":
            free, crc = struct.unpack("<II", c[48:56])
            ok += (512 <= free <= 65536 and zlib.crc32(c[512:free]) == crc
                   and zlib.crc32(c[:120] + c[128:512]) == struct.unpack("<I", c[124:128])[0])
    if not n:
        return None, "struktur", "tidak ada chunk"
    return round(ok * 100 / n, 1), "checksum", "" if ok == n else f"{n - ok} dari {n} chunk rusak"


def _hive(p):
    r = _File(p)
    end = min(r.size, 4096 + struct.unpack("<I", r.read(40, 4))[0])
    pos = 4096
    while pos < end:
        h = r.read(pos, 12)
        n = struct.unpack("<I", h[8:12])[0] if len(h) == 12 and h[:4] == b"hbin" else 0
        if n < 4096 or n % 4096 or struct.unpack("<I", h[4:8])[0] != pos - 4096:
            return round((pos - 4096) * 100 / max(1, end - 4096), 1), "struktur", f"blok hbin putus di offset {pos}"
        pos += n
    return 100, "struktur", "rantai hbin utuh; isi tidak punya checksum"


CHECKS = {"jpg": _jpg, "png": _png, "gif": _pillow, "bmp": _pillow, "webp": _pillow, "tiff": _pillow, "zip": _zip, "pdf": _pdf,
          "mp4": _av, "riff": _av, "asf": _av, "sqlite": _sqlite, "ole": _ole, "evtx": _evtx, "hive": _hive}


def check(path, group):
    with open(path, "rb") as f:
        head = f.read(16)
    if group == "riff" and head[8:12] == b"WEBP":
        group = "webp"
    if group == "mp4" and head[8:12] in (b"heic", b"heix", b"mif1", b"avif"):
        return None, "tidak ada", "decoder HEIC/AVIF tidak dipasang"
    fn = CHECKS.get(group)
    if not fn:
        return None, "tidak ada", "format ini tidak punya penguji"
    try:
        return fn(path)
    except ImportError as e:
        return None, "tidak ada", f"penguji belum dipasang: {e.name}"
    except MemoryError:
        return None, "tidak ada", "memori tidak cukup untuk menguji"
    except Exception as e:
        return None, "decoder", f"gagal dibuka: {type(e).__name__}: {e}".replace(path, "file")[:200]


def _worker(conn):
    import logging
    import signal
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    logging.disable(logging.CRITICAL)
    while True:
        try:
            job = conn.recv()
        except EOFError:
            return
        conn.send(check(*job))


class Checker:
    def __init__(self, timeout=120):
        self.timeout = timeout
        self.p = None

    def __call__(self, path, group):
        if not self.p:
            ctx = mp.get_context("spawn")
            self.conn, child = ctx.Pipe()
            p = ctx.Process(target=_worker, args=(child,), daemon=True)
            p.start()
            self.p = p
            child.close()
        try:
            self.conn.send((path, group))
            if self.conn.poll(self.timeout):
                return self.conn.recv()
            why = f"decoder tidak selesai dalam {self.timeout} detik"
        except (EOFError, OSError):
            why = "decoder crash saat membuka file"
        self.close()
        return None, "tidak ada", why

    def close(self):
        if self.p:
            self.conn.close()
            self.p.kill()
            self.p.join()
            self.p = None


def grade(persen, bukti, note):
    """teruji: 99-100% isi lolos checksum/decoder. rusak: uji gagal. belum_teruji: tidak ada cara membuktikan."""
    if bukti == "tidak ada" or (persen is None and "tidak diuji" in note) or (persen is None and "tidak didukung" in note):
        return "belum_teruji"
    if persen is not None and persen >= 99 and bukti in STRONG:
        return "teruji"
    return "belum_teruji" if persen == 100 else "rusak"
