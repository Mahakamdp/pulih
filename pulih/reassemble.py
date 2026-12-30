"""Penyambungan file terfragmentasi (bifragment gap carving, Garfinkel 2007, diulang untuk lebih dari dua bagian).

Setiap sambungan hanya diterima bila checksum atau decoder menyatakan seluruh file benar.
"""
import bisect
import struct
import time
import zlib

from .check import jpeg_ok
from .formats import Ctx, Found, jpeg, png, zip_
from .source import ExtentSource

MAX_PARTS = 5
PNG_CHUNKS = {b"IDAT", b"IEND", b"PLTE", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"tEXt", b"zTXt", b"iTXt", b"bKGD",
              b"pHYs", b"sBIT", b"hIST", b"tIME", b"eXIf", b"acTL", b"fcTL", b"fdAT", b"sPLT"}


def _cut(parts, r, s, gap):
    """Potong aliran di posisi file s lalu lompati gap byte."""
    out, p = [], 0
    for a, z in parts:
        if p + z - a <= s:
            out.append((a, z))
        elif p < s:
            out.append((a, a + s - p))
        p += z - a
        if p >= s:
            here = a + s - (p - (z - a))
            break
    return out + ([(here + gap, r.size)] if here + gap < r.size else [])


def trim(parts, size):
    out = []
    for a, z in parts:
        n = min(z - a, size)
        if n > 0:
            out.append((a, a + n))
        size -= n
    return out


def _pointer_table(d):
    """Blok indirect ext2/ext3: deret nomor blok yang hampir selalu berurutan, lalu nol."""
    n = len(d) // 4
    v = struct.unpack(f"<{n}I", d[:n * 4])
    k = next((i for i, x in enumerate(v) if not x), n)
    if not k or v[0] < 2 or any(v[k:]):
        return 0
    steps = sum(b == a + 1 for a, b in zip(v[:k], v[1:k]))
    if k == 1 or steps >= (k - 1) * .8:
        return k
    # Double indirect menunjuk tabel-tabel yang berjarak satu tabel penuh.
    return k if all(b - a == n + 1 for a, b in zip(v[:k], v[1:k])) else 0


def indirect_view(r, off):
    """ext2/ext3 menaruh tabel penunjuk di tengah file (sesudah 12 blok). Kembalikan bagian file tanpa tabel itu."""
    for bs in (1024, 2048, 4096):
        p = off + 12 * bs
        if p + bs >= r.size or not _pointer_table(r.read(p, bs)):
            continue
        parts, start = [(off, p)], p
        while len(parts) < 20000:
            t = 0
            while t < 4 and (k := _pointer_table(r.read(p, bs))):  # bisa bertumpuk: triple, double, single
                p += bs
                t += 1
                last = k
            if not t:
                break
            start, p = p, min(r.size, p + bs // 4 * bs)
            if last < bs // 4 or p >= r.size:  # tabel terakhir tidak penuh, tidak ada tabel lagi
                p = r.size
            parts.append((start, p))
            if p >= r.size:
                break
        else:
            return None
        if parts[-1][1] < r.size:
            parts[-1] = (parts[-1][0], r.size)
        return parts
    return None


def view_footers(foots, parts):
    """Pindahkan posisi footer dari koordinat sumber ke koordinat tampilan tersambung."""
    out = {}
    for pat, lst in foots.items():
        new, base = [], 0
        for a, z in parts:
            new += [x - a + base for x in lst[bisect.bisect_left(lst, a):bisect.bisect_left(lst, z)]]
            base += z - a
        out[pat] = new
    return out


def rebuild(r, off, group, footers, cluster, max_gap, budget, max_size):
    """(bagian, Found) bila file berhasil disambung dan terbukti benar, selain itu None."""
    end = time.monotonic() + budget
    fn = {"zip": _zip, "png": _png, "jpg": _jpg}.get(group)
    if not fn:
        return None
    try:
        got = fn(r, off, footers, cluster, max_gap, end, max_size)
    except (ImportError, struct.error, IndexError):
        return None
    if not got:
        return None
    parts, f = got
    return trim(parts, f.size), f


def _zip(r, off, footers, cl, max_gap, end, max_size):
    h = r.read(off, 30)
    nlen, = struct.unpack("<H", h[26:28])
    name0 = r.read(off + 30, nlen)
    for f in Ctx(footers, max_size).footers_after(b"PK\x05\x06", off, max_size + max_gap):
        if time.monotonic() > end:
            return None
        e = r.read(f, 22)
        if len(e) < 22:
            continue
        count, cds, cdo = struct.unpack("<HII", e[10:20])
        gap = f - off - cds - cdo
        if gap <= 0 or gap > max_gap or gap % cl or cds > 64 << 20:
            continue
        cd = r.read(f - cds, cds)
        ents, p = [], 0
        while p + 46 <= len(cd) and cd[p:p + 4] == b"PK\x01\x02":
            method, = struct.unpack("<H", cd[p + 10:p + 12])
            crc, csz, usz, nl, xl, kl = struct.unpack("<IIIHHH", cd[p + 16:p + 34])
            lho, = struct.unpack("<I", cd[p + 42:p + 46])
            ents.append((lho, method, crc, csz, cd[p + 46:p + 46 + nl]))
            p += 46 + nl + xl + kl
        ents.sort()
        if len(ents) != count or not ents or ents[0][0] or ents[0][4] != name0:
            continue

        def there(base, x):
            d = r.read(base + x[0], 30 + len(x[4]))
            return d[:4] == b"PK\x03\x04" and d[30:] == x[4]

        k = 0
        while k + 1 < len(ents) and there(off, ents[k + 1]):
            k += 1
        x = ents[k]
        lo, hi = x[0], ents[k + 1][0] if k + 1 < len(ents) else cdo
        s = (lo // cl + 1) * cl
        while s < hi + cl and time.monotonic() < end:
            parts = _cut([(off, r.size)], r, s, gap)
            v = ExtentSource(r, parts)
            if _entry_ok(v, x):
                size = f - off - gap + 22 + struct.unpack("<H", e[20:22])[0]
                got = zip_(v, 0, Ctx({b"PK\x05\x06": [f - off - gap]}, max_size))
                if got and got.confidence == "verified" and got.size == size:
                    return parts, got
            s += cl
    return None


def _entry_ok(v, x):
    lho, method, crc, csz, _ = x
    nl, xl = struct.unpack("<HH", v.read(lho + 26, 4))
    d = v.read(lho + 30 + nl + xl, csz)
    try:
        if method == 8:
            d = zlib.decompressobj(-15).decompress(d, 1 << 30)
        elif method:
            return True  # diuji oleh pemeriksaan arsip penuh
        return zlib.crc32(d) == crc
    except zlib.error:
        return False


def _png(r, off, footers, cl, max_gap, end, max_size):
    parts, pos = [(off, r.size)], 0
    while len(parts) <= MAX_PARTS:
        v = ExtentSource(r, parts)
        f = png(v, 0, Ctx({}, max_size), early=True)
        if not f:
            return None
        if f.confidence == "verified":
            return (parts, f) if len(parts) > 1 else None
        if f.size <= pos:
            return None
        pos = f.size  # awal chunk pertama yang gagal
        nxt = _png_gap(r, v, parts, pos, cl, max_gap, end)
        if not nxt:
            return None
        parts = nxt
    return None


def _png_gap(r, v, parts, pos, cl, max_gap, end):
    n, t = struct.unpack(">I4s", v.read(pos, 8).ljust(8, b"\0"))
    intact = t in PNG_CHUNKS and n < 1 << 28
    first = max(cl, (pos + cl - 1) // cl * cl)
    last = pos + 12 + n if intact else pos + 11
    tail0 = sum(z - a for a, z in parts[:-1])
    pre, done = 0, pos + 4
    for s in range(first, last + 1, cl):
        if s <= tail0:
            continue
        here = parts[-1][0] + s - tail0
        whole_header = s >= pos + 8
        if whole_header:
            pre = zlib.crc32(v.read(done, s - done), pre)
            done = s
        for gap in range(cl, min(max_gap, r.size - here) + 1, cl):
            if not gap % (cl * 256) and time.monotonic() > end:
                return None
            if whole_header:
                left, q, crc = pos + 8 + n - s, here + gap, pre
                if left < 0:  # titik potong di dalam CRC
                    d = v.read(pos + 8 + n, s - pos - 8 - n) + r.read(q, 4 + left)
                    ok = d == struct.pack(">I", zlib.crc32(v.read(pos + 4, n + 4)))
                else:
                    d = r.read(q, left + 4)
                    ok = len(d) == left + 4 and zlib.crc32(d[:left], crc) == struct.unpack(">I", d[left:])[0]
            else:
                k = s - pos
                h = (v.read(pos, k) if k else b"") + r.read(here + gap, 8 - k)
                if h[4:8] not in PNG_CHUNKS:
                    continue
                m = struct.unpack(">I", h[:4])[0]
                if m > 1 << 26:
                    continue
                d = h + r.read(here + gap + 8 - k, m + 4)
                ok = len(d) == m + 12 and zlib.crc32(d[4:-4]) == struct.unpack(">I", d[-4:])[0]
            if ok:
                return _cut(parts, r, s, gap)
    return None


def _entropy(d):
    """Isi blok ini mungkin data Huffman JPEG: tidak ada penanda terlarang dan tidak seragam."""
    i = d.find(b"\xff")
    while 0 <= i < len(d) - 1:
        if d[i + 1] == 0xD9:
            return True
        if d[i + 1] != 0 and not 0xD0 <= d[i + 1] <= 0xD7:
            return d[i + 1] in (0xC4, 0xDA)
        i = d.find(b"\xff", i + 2)
    return len(set(d[:512])) >= 100


def _seamless(d, s):
    """Gambar menyambung mulus di titik potong: tidak ada lompatan warna atau pergeseran antarbaris blok."""
    import numpy as np
    import simplejpeg
    opt = dict(colorspace="GRAY", min_height=1, min_width=1, min_factor=8)
    try:
        full = simplejpeg.decode_jpeg(d, **opt)[:, :, 0].astype(int)
        head = simplejpeg.decode_jpeg(d[:s] + b"\xff\xd9", strict=False, **opt)[:, :, 0].astype(int)
    except ValueError:
        return False
    diff = np.nonzero((np.abs(full - head) > 2).any(axis=1))[0]
    if not len(diff) or len(full) < 8:
        return False
    y = max(1, int(diff[0]))  # baris blok pertama yang berasal dari bagian kedua
    step = np.abs(np.diff(full, axis=0)).mean(axis=1)
    near = step[max(0, y - 1):y + 3].max()
    rest = np.concatenate([step[:max(0, y - 1)], step[y + 3:]])
    if not len(rest):
        return False
    return near <= max(np.percentile(rest, 95), np.median(rest) * 1.6) + 1


def _jpg(r, off, footers, cl, max_gap, end, max_size):
    ctx = Ctx({}, min(max_size, 100 << 20))
    f = jpeg(ExtentSource(r, [(off, r.size)]), 0, ctx)
    if not f or f.confidence != "partial":
        return None
    # Penanda terlarang muncul tidak jauh sesudah titik putus, jadi cukup coba beberapa batas cluster sebelumnya.
    top = f.size // cl * cl
    cuts = range(top, max(cl, top - 3 * cl) - 1, -cl)
    for gap in range(cl, max_gap + 1, cl):
        if time.monotonic() > end:
            return None
        for s in cuts:
            here = off + s + gap
            if here >= r.size or not _entropy(r.read(here, cl)):
                continue
            parts = _cut([(off, r.size)], r, s, gap)
            v = ExtentSource(r, parts)
            g = jpeg(v, 0, ctx)
            if not g or g.confidence == "partial":
                continue
            d = v.read(0, g.size)
            if jpeg_ok(d) is None and _seamless(d, s):
                return parts, Found("jpg", g.size, "joined", "sambungan JPG dipilih lewat pencarian, periksa gambarnya")
    return None
