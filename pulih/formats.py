"""Pengenal format: menentukan akhir file dari strukturnya, bukan sekadar pasangan header/footer.

Setiap validator menerima (r, off, ctx) dan mengembalikan Found atau None.
Tingkat keyakinan:
  verified    checksum di dalam format cocok
  structural  struktur terbaca utuh sampai penutup file
  header      ukuran hanya diambil dari header, isi tidak dapat dipastikan
  partial     struktur putus di tengah (terpotong, terfragmentasi, atau tertimpa)
"""
import bisect
import io
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass

MB = 1024 * 1024
GB = 1024 * MB


@dataclass
class Found:
    ext: str
    size: int
    confidence: str
    note: str = ""


@dataclass
class Ctx:
    footers: dict  # pola -> daftar offset terurut
    max_size: int

    def footers_after(self, pat, off, limit):
        lst = self.footers.get(pat, [])
        i = bisect.bisect_left(lst, off)
        while i < len(lst) and lst[i] < off + limit:
            yield lst[i]
            i += 1


ZERO = bytes(4096)


def jpeg(r, off, ctx):
    end = min(r.size, off + min(ctx.max_size, 200 * MB))
    p, sof, sos = off + 2, False, False

    def stop(at, why):
        return Found("jpg", at - off, "partial", why) if sof and sos else None

    while p < end:
        h = r.read(p, 4)
        if len(h) < 2 or h[0] != 0xFF:
            return stop(p, "penanda JPEG tidak sah")
        m = h[1]
        if m == 0xFF:
            p += 1
            continue
        if m == 0xD9:
            return Found("jpg", p + 2 - off, "structural") if sof and sos else None
        if not (m in (0xC4, 0xDA, 0xDB, 0xDC, 0xDD, 0xFE) or 0xC0 <= m <= 0xCF or 0xE0 <= m <= 0xEF):
            return stop(p, "penanda JPEG tidak sah")
        if len(h) < 4:
            return stop(p, "sumber berakhir")
        n = struct.unpack(">H", h[2:])[0]
        if n < 2:
            return stop(p, "panjang segmen tidak sah")
        if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC):
            sof = True
        p += 2 + n
        if m != 0xDA:
            continue
        sos = True
        while True:  # data entropi: lompat ke penanda berikutnya
            d = r.read(p, 65536)
            if len(d) < 2 or p >= end:
                return stop(min(p, end), "tidak ada penanda akhir")
            z = d.find(ZERO)
            lim = z if z >= 0 else len(d) - 1
            i = d.find(b"\xff", 0, lim)
            while i >= 0 and (d[i + 1] == 0 or 0xD0 <= d[i + 1] <= 0xD7):
                i = d.find(b"\xff", i + 2, lim)
            if i >= 0:
                p += i
                break
            if z >= 0:
                return stop(p + z, "blok kosong di tengah data gambar")
            p += lim
    return stop(end, "melewati batas ukuran")


def png(r, off, ctx, early=False):
    """early=True melaporkan juga PNG yang putus sebelum chunk gambar pertama selesai (untuk penyambungan)."""
    p, end, idat = off + 8, min(r.size, off + min(ctx.max_size, 500 * MB)), False
    first = True
    while p + 12 <= end:
        n, t = struct.unpack(">I4s", r.read(p, 8))
        ok = t.isalpha() and p + 12 + n <= end and (not first or (t == b"IHDR" and n == 13))
        if ok:
            crc, q, left = zlib.crc32(t), p + 8, n
            while left:
                d = r.read(q, min(left, MB))
                crc = zlib.crc32(d, crc)
                q += len(d)
                left -= len(d)
            ok = crc == struct.unpack(">I", r.read(q, 4))[0]
        if not ok:
            return Found("png", p - off, "partial", "checksum chunk PNG salah") if idat or (early and not first) else None
        first = False
        idat = idat or t == b"IDAT"
        p += 12 + n
        if t == b"IEND":
            return Found("png", p - off, "verified") if idat else None
    return Found("png", p - off, "partial", "tidak ada IEND") if idat else None


def gif(r, off, ctx):
    h = r.read(off, 13)
    if len(h) < 13 or not h[6:8].strip(b"\0") or not h[8:10].strip(b"\0"):
        return None
    p = off + 13 + (3 * (2 << (h[10] & 7)) if h[10] & 0x80 else 0)
    end, img = min(r.size, off + min(ctx.max_size, 200 * MB)), False

    def bad(at, why):
        return Found("gif", at - off, "partial", why) if img else None

    while p < end:
        b = r.read(p, 10)
        if b[:1] == b"\x3b":
            return Found("gif", p + 1 - off, "structural") if img else None
        if b[:1] == b"\x21":
            q = p + 2
        elif b[:1] == b"\x2c" and len(b) == 10:
            q = p + 11 + (3 * (2 << (b[9] & 7)) if b[9] & 0x80 else 0)
            img = True
        else:
            return bad(p, "blok GIF tidak sah")
        while True:
            n = r.read(q, 1)
            if not n or q >= end:
                return bad(min(q, end), "GIF terpotong")
            q += 1 + n[0]
            if not n[0]:
                break
        p = q
    return bad(end, "GIF terpotong")


def bmp(r, off, ctx):
    h = r.read(off, 34)
    if len(h) < 34:
        return None
    size, res, data, dib, w, hh, planes, bpp, comp = struct.unpack("<IIIIiiHHI", h[2:34])
    if (res or dib not in (40, 52, 56, 108, 124) or planes != 1 or bpp not in (1, 4, 8, 16, 24, 32)
            or not 0 < w < 65536 or not 0 < abs(hh) < 65536 or comp > 6 or data < 14 + dib):
        return None
    need = data + ((w * bpp + 31) // 32 * 4) * abs(hh)
    if comp in (0, 3):
        if size not in (0, need, need + 2):
            return None
        size = max(size, need)
    if not data < size <= min(ctx.max_size, GB) or off + size > r.size:
        return None
    return Found("bmp", size, "header")


def pdf(r, off, ctx):
    last = None
    nxt = next((x for x in ctx.footers_after(b"%PDF-", off + 5, 2 * GB)), r.size)
    for f in ctx.footers_after(b"%%EOF", off, min(ctx.max_size, 2 * GB)):
        if f >= nxt:
            break
        if b"startxref" not in r.read(max(off, f - 64), 64):
            continue
        tail = r.read(f + 5, 64)
        eol = 2 if tail[:2] == b"\r\n" else 1 if tail[:1] in (b"\r", b"\n") else 0
        last = f + 5 + eol
        # Pembaruan inkremental/linearized langsung dilanjutkan objek berikutnya.
        if not re.match(rb"\s*(\d+ \d+ obj|xref|%)", tail):
            break
    return Found("pdf", last - off, "structural") if last else None


class _Sub(io.RawIOBase):
    def __init__(self, r, off, size):
        self.r, self.off, self.n, self.p = r, off, size, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, o, w=0):
        self.p = max(0, o + (0, self.p, self.n)[w])
        return self.p

    def tell(self):
        return self.p

    def readinto(self, b):
        d = self.r.read(self.off + self.p, min(len(b), max(0, self.n - self.p)))
        b[: len(d)] = d
        self.p += len(d)
        return len(d)


def _zip_kind(names, z):
    s = set(names)
    if "[Content_Types].xml" in s:
        for pre, e in (("word/", "docx"), ("xl/", "xlsx"), ("ppt/", "pptx")):
            if any(n.startswith(pre) for n in names):
                return e
    if "AndroidManifest.xml" in s:
        return "apk"
    if "mimetype" in s and z.getinfo("mimetype").file_size < 200:
        m = z.read("mimetype")
        for k, e in ((b"epub", "epub"), (b"document.text", "odt"), (b"spreadsheet", "ods"), (b"presentation", "odp")):
            if k in m:
                return e
    return "jar" if "META-INF/MANIFEST.MF" in s else "zip"


def zip_(r, off, ctx):
    h = r.read(off, 30)
    if len(h) < 30:
        return None
    ver, _, method = struct.unpack("<HHH", h[4:10])
    nlen = struct.unpack("<H", h[26:28])[0]
    if (ver & 0xFF) > 63 or method not in (0, 1, 6, 8, 9, 12, 14, 93, 95, 98, 99) or not 0 < nlen < 4096:
        return None
    for f in ctx.footers_after(b"PK\x05\x06", off, min(ctx.max_size, 4 * GB)):
        e = r.read(f, 22)
        if len(e) < 22:
            continue
        cds, cdo, clen = struct.unpack("<IIH", e[12:22])
        # Cocokkan posisi direktori pusat supaya EOCD milik arsip lain tidak terpakai.
        if cdo + cds != f - off or r.read(off + cdo, 4) != b"PK\x01\x02" or r.read(off + cdo + 42, 4) != bytes(4):
            continue
        size = f + 22 + clen - off
        ext, budget = "zip", 2 * GB
        try:
            with zipfile.ZipFile(io.BufferedReader(_Sub(r, off, size), 65536)) as z:
                infos = z.infolist()
                ext = _zip_kind([i.filename for i in infos], z)
                for i in infos:
                    if i.flag_bits & 1:
                        return Found(ext, size, "structural", "arsip berpassword, isi tidak diuji")
                    with z.open(i) as m:
                        while d := m.read(MB):
                            budget -= len(d)
                            if budget < 0:
                                return Found(ext, size, "structural", "terlalu besar untuk uji CRC penuh")
        except NotImplementedError:
            return Found(ext, size, "structural", "metode kompresi tidak didukung untuk uji CRC")
        except Exception as ex:
            return Found(ext, size, "partial", f"isi arsip rusak: {type(ex).__name__}")
        return Found(ext, size, "verified")
    return None


ATOMS = {b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"moof", b"mfra", b"sidx",
         b"styp", b"meta", b"pnot", b"udta", b"prft", b"emsg"}


def mp4(r, off, ctx):
    n = struct.unpack(">I", r.read(off, 4))[0]
    if not 16 <= n <= 512 or n % 4:
        return None
    brand = r.read(off + 8, 4)
    ext = {b"qt  ": "mov", b"heic": "heic", b"heix": "heic", b"mif1": "heic", b"avif": "avif",
           b"M4A ": "m4a"}.get(brand, "3gp" if brand[:2] == b"3g" else "mp4")
    p, seen = off, set()
    while p + 8 <= r.size:
        n, t = struct.unpack(">I4s", r.read(p, 8))
        if t not in ATOMS or (t == b"ftyp" and p != off):
            break
        if n == 1:
            b = r.read(p + 8, 8)
            n = struct.unpack(">Q", b)[0] if len(b) == 8 else 0
        if n < 8 or p + n - off > ctx.max_size:
            break
        if p + n > r.size:
            return Found(ext, r.size - off, "partial", "sumber berakhir sebelum video selesai")
        seen.add(t)
        p += n
    if b"mdat" not in seen:
        return None
    if seen & {b"moov", b"moof", b"meta"}:
        return Found(ext, p - off, "structural")
    return Found(ext, p - off, "partial", "indeks video (moov) tidak ditemukan sesudah data")


def mov(r, off, ctx):
    """QuickTime lama tanpa ftyp: dimulai langsung dengan moov, mdat, wide, atau pnot."""
    p, moov, mdat, prev = off, False, False, b""
    while p + 8 <= r.size:
        n, t = struct.unpack(">I4s", r.read(p, 8))
        if t not in ATOMS or (t == b"ftyp"):
            break
        if n == 1:
            n = struct.unpack(">Q", r.read(p + 8, 8).ljust(8, b"\0"))[0]
        if n < 8 or p + n > r.size or p + n - off > ctx.max_size or (t == b"moov" and moov):
            break
        if t == b"moov":
            if r.read(p + 12, 4) not in (b"mvhd", b"cmov"):
                break
            moov = True
        mdat = mdat or t == b"mdat"
        p += n
    return Found("mov", p - off, "structural") if moov and mdat else None


def asf(r, off, ctx):
    h = r.read(off, 30)
    if len(h) < 30:
        return None
    n = struct.unpack("<Q", h[16:24])[0]
    if not 30 < n < 16 * MB:
        return None
    d = r.read(off, n)
    i = d.find(bytes.fromhex("a1dcab8c47a9cf118ee400c00c205365"))
    if i < 0 or i + 48 > len(d):
        return None
    size = struct.unpack("<Q", d[i + 40:i + 48])[0]
    if size <= n or size > ctx.max_size:
        return None
    ext = "wmv" if bytes.fromhex("c0ef19bc4d5bcf11a8fd00805f5c442b") in d else "wma"
    if off + size > r.size:
        return Found(ext, r.size - off, "partial", "sumber berakhir sebelum file selesai")
    return Found(ext, size, "header")


def riff(r, off, ctx):
    h = r.read(off, 16)
    kind = {b"WAVE": "wav", b"AVI ": "avi", b"WEBP": "webp"}.get(h[8:12])
    n = struct.unpack("<I", h[4:8])[0]
    if not kind or n < 12 or not h[12:15].isalnum():
        return None
    p = off + 8 + n + (n & 1)
    while kind == "avi" and (x := r.read(p, 12))[:4] == b"RIFF" and x[8:] == b"AVIX":
        p += 8 + struct.unpack("<I", x[4:8])[0]
    if p - off > ctx.max_size:
        return None
    if p > r.size:
        return Found(kind, r.size - off, "partial", "sumber berakhir sebelum file selesai")
    return Found(kind, p - off, "header")


def sqlite(r, off, ctx):
    h = r.read(off, 101)
    if len(h) < 101 or h[21:24] != b"\x40\x20\x20" or h[100] not in (2, 5, 10, 13):
        return None
    ps = struct.unpack(">H", h[16:18])[0]
    ps = 65536 if ps == 1 else ps
    pages = struct.unpack(">I", h[28:32])[0]
    if ps < 512 or ps & (ps - 1) or not pages or ps * pages > ctx.max_size:
        return None
    size = ps * pages
    if off + size > r.size:
        return Found("sqlite", r.size - off, "partial", "sumber berakhir sebelum database selesai")
    note = "" if h[24:28] == h[92:96] else "jumlah halaman di header mungkin usang"
    return Found("sqlite", size, "header", note)


def sevenz(r, off, ctx):
    h = r.read(off, 32)
    if len(h) < 32 or zlib.crc32(h[12:32]) != struct.unpack("<I", h[8:12])[0]:
        return None
    no, ns, crc = struct.unpack("<QQI", h[12:32])
    size = 32 + no + ns
    if not ns or size > ctx.max_size:
        return None
    if off + size > r.size:
        return Found("7z", r.size - off, "partial", "sumber berakhir sebelum arsip selesai")
    if ns < 64 * MB and zlib.crc32(r.read(off + 32 + no, ns)) == crc:
        return Found("7z", size, "structural")
    return Found("7z", size, "partial", "checksum indeks 7z salah")


def ole(r, off, ctx):
    h = r.read(off, 512)
    if len(h) < 512 or h[28:30] != b"\xfe\xff":
        return None
    shift = struct.unpack("<H", h[30:32])[0]
    if shift not in (9, 12):
        return None
    ss = 1 << shift
    nfat, dirsec = struct.unpack("<II", h[44:52])
    difsec, ndif = struct.unpack("<II", h[68:76])
    if not nfat or nfat * (ss // 4) * ss > ctx.max_size + (ss // 4) * ss:
        return None

    def sec(i):
        return r.read(off + (i + 1) * ss, ss)

    ids = list(struct.unpack("<109I", h[76:512]))
    for _ in range(min(ndif, 100000)):
        d = sec(difsec)
        if len(d) < ss:
            break
        v = struct.unpack(f"<{ss // 4}I", d)
        ids += v[:-1]
        difsec = v[-1]
    last, fat = -1, []
    for k, i in enumerate(ids[:nfat]):
        d = sec(i) if i < 0xFFFFFFFA else b""
        if len(d) < ss:
            return Found("ole", min(r.size, off + (last + 2) * ss) - off, "partial", "tabel OLE terputus") if last > 0 else None
        v = struct.unpack(f"<{ss // 4}I", d)
        fat += v
        last = max([last] + [k * len(v) + j for j, x in enumerate(v) if x != 0xFFFFFFFF])
    if last < 0:
        return None
    # Tanda sektor FAT di dalam tabel harus konsisten dengan daftar di header.
    if any(i >= len(fat) or fat[i] != 0xFFFFFFFD for i in ids[:nfat]):
        return None
    names, s, seen = set(), dirsec, set()
    while s < len(fat) and s not in seen and len(seen) < 4096:
        seen.add(s)
        d = sec(s)
        for j in range(0, len(d) - 127, 128):
            nl = struct.unpack("<H", d[j + 64:j + 66])[0]
            if 2 <= nl <= 64:
                names.add(d[j:j + nl - 2].decode("utf-16le", "replace"))
        s = fat[s]
    ext = "ole"
    for n, e in (("WordDocument", "doc"), ("Workbook", "xls"), ("Book", "xls"),
                 ("PowerPoint Document", "ppt"), ("__properties_version1.0", "msg")):
        if n in names:
            ext = e
            break
    size = (last + 2) * ss
    if "Root Entry" not in names:
        return Found(ext, min(size, r.size - off), "partial", "direktori OLE rusak")
    if off + size > r.size:
        return Found(ext, r.size - off, "partial", "sumber berakhir sebelum file selesai")
    return Found(ext, size, "structural")


def regf(r, off, ctx):
    h = r.read(off, 512)
    if len(h) < 512:
        return None
    x = 0
    for v in struct.unpack("<127I", h[:508]):
        x ^= v
    x = {0: 1, 0xFFFFFFFF: 0xFFFFFFFE}.get(x, x)
    size = struct.unpack("<I", h[40:44])[0] + 4096
    if x != struct.unpack("<I", h[508:512])[0] or size % 4096 or size > ctx.max_size:
        return None
    if off + size > r.size or r.read(off + 4096, 4) != b"hbin":
        return Found("hive", min(size, r.size - off), "partial", "isi hive tidak menyambung ke header")
    return Found("hive", size, "header")


def evtx(r, off, ctx):
    h = r.read(off, 128)
    if len(h) < 128 or zlib.crc32(h[:120]) != struct.unpack("<I", h[124:128])[0]:
        return None
    n = struct.unpack("<H", h[42:44])[0]
    good = 0
    while good < n and r.read(off + 4096 + good * 65536, 8) == b"ElfChnk\0":
        good += 1
    if not good:
        return None
    size = min(4096 + good * 65536, r.size - off)
    if good < n:
        return Found("evtx", size, "partial", f"hanya {good} dari {n} chunk menyambung")
    return Found("evtx", size, "structural")


def tiff(r, off, ctx):
    """TIFF dan RAW kamera berbasis TIFF (DNG, NEF, CR2): akhir file = ujung data terjauh yang ditunjuk IFD."""
    e = "<" if r.read(off, 1) == b"I" else ">"
    first, = struct.unpack(e + "I", r.read(off + 4, 4).ljust(4, b"\0"))
    if first < 8 or first > ctx.max_size:
        return None
    width = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}
    todo, seen, end, tags, make = [first], set(), 8, set(), b""
    while todo and len(seen) < 200:
        p = todo.pop()
        if p in seen or not p:
            continue
        seen.add(p)
        n = struct.unpack(e + "H", r.read(off + p, 2).ljust(2, b"\0"))[0]
        d = r.read(off + p + 2, n * 12 + 4)
        if not 0 < n < 1000 or len(d) < n * 12 + 4:
            if len(seen) == 1:
                return None
            continue
        end, vals = max(end, p + 6 + n * 12), {}
        for k in range(n):
            tag, typ, cnt = struct.unpack(e + "HHI", d[k * 12:k * 12 + 8])
            if typ not in width:
                if len(seen) == 1:
                    return None
                continue
            size, raw = width[typ] * cnt, d[k * 12 + 8:k * 12 + 12]
            if size > 4:
                at, = struct.unpack(e + "I", raw)
                if at + size > ctx.max_size:
                    return None
                end = max(end, at + size)
                raw = r.read(off + at, size) if size <= 4 * MB else b""
            if tag == 271:
                make = raw
            if typ in (3, 4, 13) and tag in (256, 257, 273, 279, 324, 325, 330, 513, 514, 34665, 34853):
                f = "H" if typ == 3 else "I"
                m = min(cnt, len(raw) // width[typ])
                vals[tag] = struct.unpack(f"{e}{m}{f}", raw[:m * width[typ]])
        tags |= set(vals)
        for a, b in ((273, 279), (324, 325), (513, 514)):
            for x, y in zip(vals.get(a, ()), vals.get(b, ())):
                end = max(end, x + y)
        for t in (330, 34665, 34853):
            todo += vals.get(t, ())
        todo += struct.unpack(e + "I", d[-4:])
    if not tags & {273, 324, 330, 513} or 256 not in tags or end > ctx.max_size:
        return None
    ext = "cr2" if r.read(off + 8, 2) == b"CR" else "nef" if make.upper().startswith(b"NIKON") else "tif"
    if off + end > r.size:
        return Found(ext, r.size - off, "partial", "sumber berakhir sebelum file selesai")
    return Found(ext, end, "header")


# (kelompok, magic, posisi magic dari awal file, validator)
SIGNATURES = [
    ("jpg", b"\xff\xd8\xff", 0, jpeg),
    ("png", b"\x89PNG\r\n\x1a\n", 0, png),
    ("gif", b"GIF87a", 0, gif),
    ("gif", b"GIF89a", 0, gif),
    ("bmp", b"BM", 0, bmp),
    ("pdf", b"%PDF-", 0, pdf),
    ("zip", b"PK\x03\x04", 0, zip_),
    ("mp4", b"ftyp", 4, mp4),
    ("mp4", b"moov", 4, mov),
    ("mp4", b"mdat", 4, mov),
    ("mp4", b"wide", 4, mov),
    ("mp4", b"pnot", 4, mov),
    ("asf", bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c"), 0, asf),
    ("riff", b"RIFF", 0, riff),
    ("sqlite", b"SQLite format 3\0", 0, sqlite),
    ("7z", b"7z\xbc\xaf\x27\x1c", 0, sevenz),
    ("ole", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, ole),
    ("tiff", b"II*\0", 0, tiff),
    ("tiff", b"MM\0*", 0, tiff),
    ("hive", b"regf", 0, regf),
    ("evtx", b"ElfFile\0", 0, evtx),
]
GROUPS = list(dict.fromkeys(s[0] for s in SIGNATURES))
FOOTERS = {"pdf": [b"%%EOF", b"%PDF-"], "zip": [b"PK\x05\x06"]}
EXT_GROUP = {"jpeg": "jpg", "tif": "tiff", "dng": "tiff", "nef": "tiff", "cr2": "tiff", "docx": "zip", "xlsx": "zip", "pptx": "zip", "apk": "zip", "jar": "zip", "odt": "zip",
             "ods": "zip", "odp": "zip", "epub": "zip", "mov": "mp4", "wmv": "asf", "wma": "asf", "m4a": "mp4", "heic": "mp4", "avif": "mp4",
             "3gp": "mp4", "wav": "riff", "avi": "riff", "webp": "riff", "db": "sqlite", "doc": "ole",
             "xls": "ole", "ppt": "ole", "msg": "ole"}


def sniff(head):
    """Kelompok format dari byte awal, atau None."""
    for g, magic, pos, _ in SIGNATURES:
        if head[pos:pos + len(magic)] == magic:
            return g
    return None
