"""Pemulihan ext3/ext4 dari jurnal jbd2.

Saat file dihapus, ext4 mengosongkan penunjuk blok di inode dan (kernel baru) menghapus namanya. Salinan lama
blok inode dan direktori masih tersimpan di jurnal sampai tertimpa, sehingga nama, waktu, dan lokasi data dapat
diambil kembali.
"""
import bisect
import struct
from collections import defaultdict

from . import fs as F

MAGIC = b"\xc0\x3b\x39\x98"
MB = 1024 * 1024


class Ext:
    def __init__(self, src, v):
        self.src, self.b = src, v.offset
        s = src.read(v.offset + 1024, 1024)
        self.inodes, = struct.unpack("<I", s[:4])
        self.blocks, = struct.unpack("<I", s[4:8])
        self.first, lbs = struct.unpack("<II", s[20:28])
        self.bpg, _, self.ipg = struct.unpack("<III", s[32:44])
        self.isz = struct.unpack("<H", s[88:90])[0] if struct.unpack("<I", s[76:80])[0] else 128
        incompat = struct.unpack("<I", s[96:100])[0]
        self.bs = 1024 << lbs
        if incompat & 0x10:
            raise ValueError("fitur meta_bg belum didukung")
        dsz = struct.unpack("<H", s[254:256])[0]
        dsz = dsz if incompat & 0x80 and dsz >= 64 else 32
        if incompat & 0x80:
            self.blocks |= struct.unpack("<I", s[336:340])[0] << 32
        n = (self.blocks - self.first + self.bpg - 1) // self.bpg
        gd = src.read(self.b + (self.first + 1) * self.bs, n * dsz)
        self.tables = []
        for g in range(n):
            e = gd[g * dsz:(g + 1) * dsz]
            t = struct.unpack("<I", e[8:12])[0]
            if dsz >= 64:
                t |= struct.unpack("<I", e[40:44])[0] << 32
            self.tables.append((t, g))
        self.tblocks = (self.ipg * self.isz + self.bs - 1) // self.bs
        self.sorted = sorted(self.tables)

    def block(self, n):
        return self.src.read(self.b + n * self.bs, self.bs) if 0 < n < self.blocks else b""

    def inode_at(self, blk):
        """Nomor inode pertama bila blk bagian dari tabel inode."""
        i = bisect.bisect_right(self.sorted, (blk, 1 << 60)) - 1
        if i >= 0:
            t, g = self.sorted[i]
            if blk < t + self.tblocks:
                return g * self.ipg + (blk - t) * (self.bs // self.isz) + 1
        return None

    def inode(self, ino):
        g, i = divmod(ino - 1, self.ipg)
        return self.src.read(self.b + self.tables[g][0] * self.bs + i * self.isz, self.isz)


def journal_blocks(v, bs):
    """Petakan blok filesystem -> [(urutan transaksi, posisi di jurnal, escape)] dari transaksi yang masih utuh."""
    j = v.fs.open_meta(inode=8)
    size = j.info.meta.size

    def jread(i):
        return j.read_random(i * bs, bs)

    sb = jread(0) if size else b""
    if sb[:4] != MAGIC or struct.unpack(">I", sb[4:8])[0] not in (3, 4):
        raise ValueError("superblock jurnal tidak ditemukan")
    jbs, maxlen, first = struct.unpack(">III", sb[12:24])
    incompat = struct.unpack(">I", sb[40:44])[0] if sb[7] == 4 else 0
    if jbs != bs:
        raise ValueError("ukuran blok jurnal berbeda")
    v3, v2, b64 = incompat & 0x10, incompat & 8, incompat & 2
    tsz = 16 if v3 else 12 + (2 if v2 else 0) - (0 if b64 else 4)
    limit = bs - (4 if v2 or v3 else 0)
    maxlen = min(maxlen, size // bs)
    heads = {}
    step = max(1, 4 * MB // bs)
    for a in range(first, maxlen, step):
        d = j.read_random(a * bs, min(step, maxlen - a) * bs)
        for k in range(0, len(d), bs):
            if d[k:k + 4] == MAGIC:
                heads[a + k // bs] = struct.unpack(">II", d[k + 4:k + 12])
    wrap = lambda i: first + (i - first) % (maxlen - first)
    out = defaultdict(list)
    for pos, (typ, seq) in heads.items():
        if typ != 1:
            continue
        d, p, i, tags = jread(pos), 12, pos, []
        while p + tsz <= limit:
            if v3:
                lo, fl, hi = struct.unpack(">III", d[p:p + 12])
            else:
                lo, _, fl = struct.unpack(">IHH", d[p:p + 8])
                hi = struct.unpack(">I", d[p + 8:p + 12])[0] if b64 else 0
            p += tsz + (0 if fl & 2 else 16)
            i = wrap(i + 1)
            tags.append(((hi << 32 if b64 else 0) | lo, i, fl & 1))
            if fl & 8:
                break
        # Data dianggap utuh bila rantai transaksi ini masih mencapai blok commit yang sama.
        nxt = wrap(i + 1)
        while heads.get(nxt, (0, 0))[1] == seq and heads[nxt][0] == 5:
            nxt = wrap(nxt + 1)
        if any(t[1] in heads for t in tags) or heads.get(nxt, (0, 0))[1] != seq or heads[nxt][0] not in (1, 2):
            continue
        for blk, at, esc in tags:
            out[blk].append((seq, at, esc))
    for lst in out.values():
        lst.sort()

    def read(at, esc):
        d = jread(at)
        return MAGIC + d[4:] if esc else d
    return out, read


def dirents(d, inodes):
    """Entri direktori bila blok ini memang blok direktori, selain itu None."""
    p, out = 0, []
    while p < len(d):
        if p + 8 > len(d):
            return None
        ino, rl, nl, ft = struct.unpack("<IHBB", d[p:p + 8])
        if rl < 8 or rl % 4 or p + rl > len(d) or nl + 8 > rl or ino > inodes or (ft > 7 and ft != 0xDE):
            return None
        if ino and nl:
            name = d[p + 8:p + 8 + nl]
            if b"\0" in name or b"/" in name:
                return None
            out.append((ino, ft, name.decode("utf-8", "replace")))
        p += rl
    return out


def recover(src, v, log=lambda *a: None):
    try:
        e = Ext(src, v)
        jmap, jread = journal_blocks(v, e.bs)
    except (ValueError, OSError, struct.error, IndexError) as x:
        log(f"Jurnal volume {v.index} tidak dapat dipakai: {x}")
        return
    log(f"Jurnal volume {v.index}: {sum(map(len, jmap.values()))} salinan blok dari {len(jmap)} blok")
    copies = {}  # (inode, generasi) -> (seq, data) terbaru yang masih menunjuk blok
    owner, names = {}, defaultdict(list)
    for blk, vers in jmap.items():
        base = e.inode_at(blk)
        for seq, at, esc in vers:
            d = jread(at, esc)
            if base is None:
                ents = dirents(d, e.inodes)
                if ents:
                    if ents[0][2] == ".":
                        owner[blk] = ents[0][0]
                    for ino, ft, nm in ents:
                        if nm not in (".", ".."):
                            names[ino].append((seq, blk, nm))
                continue
            for k in range(e.bs // e.isz):
                i = d[k * e.isz:(k + 1) * e.isz]
                mode, links = struct.unpack("<H", i[:2])[0], struct.unpack("<H", i[26:28])[0]
                if mode >> 12 not in (4, 8) or not links or not any(i[40:100]):
                    continue
                size = struct.unpack("<I", i[4:8])[0] | struct.unpack("<I", i[108:112])[0] << 32
                key = (base + k, i[100:104])
                if size and (key not in copies or copies[key][0] <= seq):
                    copies[key] = (seq, i)

    def versions(blk):
        yield e.block(blk)
        for _, at, esc in reversed(jmap.get(blk, [])):
            yield jread(at, esc)

    def extents(h, depth=0):
        magic, n, _, dep = struct.unpack("<HHHH", h[:8])
        if magic != 0xF30A or n > (len(h) - 12) // 12 or dep > 5 or depth > 5:
            raise ValueError("pohon extent rusak")
        out = []
        for k in range(n):
            x = h[12 + k * 12:24 + k * 12]
            if dep:
                lo, hi = struct.unpack("<IH", x[4:10])
                for d in versions(hi << 32 | lo):
                    if d[:2] == b"\x0a\xf3" and d[2:4] != b"\0\0" and struct.unpack("<H", d[6:8])[0] == dep - 1:
                        out += extents(d, depth + 1)
                        break
                else:
                    raise ValueError("blok indeks extent hilang")
            else:
                lb, ln, hi, lo = struct.unpack("<IHHI", x)
                if ln <= 32768:  # lebih besar berarti belum ditulis, isinya nol
                    out.append((lb, hi << 32 | lo, ln))
        return out

    def indirect(ib):
        ptr = struct.unpack("<15I", ib)
        out, per = [(k, b, 1) for k, b in enumerate(ptr[:12]) if b], e.bs // 4

        def walk(b, lvl, base):
            if not b:
                return
            for d in versions(b):
                if len(d) == e.bs and any(d):
                    break
            else:
                raise ValueError("blok indirect hilang")
            for k, x in enumerate(struct.unpack(f"<{per}I", d)):
                if x and lvl == 1:
                    out.append((base + k, x, 1))
                elif x:
                    walk(x, lvl - 1, base + k * per ** (lvl - 1))
        walk(ptr[12], 1, 12)
        walk(ptr[13], 2, 12 + per)
        walk(ptr[14], 3, 12 + per + per * per)
        return out

    def blockmap(i):
        flags = struct.unpack("<I", i[32:36])[0]
        if flags & 0x10000000:
            raise ValueError("data inline belum didukung")
        m = extents(i[40:100]) if flags & 0x80000 else indirect(i[40:100])
        if any(not 0 < p < e.blocks or p + n > e.blocks for _, p, n in m):
            raise ValueError("penunjuk blok di luar filesystem")
        out = []
        for lb, p, n in sorted(m):  # gabungkan yang bersambung
            if out and out[-1][0] + out[-1][2] == lb and out[-1][1] + out[-1][2] == p:
                out[-1][2] += n
            else:
                out.append([lb, p, n])
        return out

    # Pemilik blok direktori: dari inode direktori di jurnal, lalu inode direktori yang masih aktif.
    dirs = {ino: i for (ino, _), (_, i) in sorted(copies.items(), key=lambda x: x[1][0]) if i[1] >> 4 == 4}
    for ino in {o for o in owner.values()} | set(names) | {2}:
        i = e.inode(ino)
        if len(i) >= 128 and i[1] >> 4 == 4 and any(i[40:100]):
            dirs[ino] = i
    for ino, i in dirs.items():
        try:
            for _, p, n in blockmap(i):
                for b in range(p, p + min(n, 65536)):
                    if b in jmap:
                        owner.setdefault(b, ino)
        except ValueError:
            pass
    for ino, i in dirs.items():  # nama folder yang masih aktif dan tidak ada di jurnal
        try:
            for _, p, n in blockmap(i):
                for b in range(p, p + min(n, 4096)):
                    for c, ft, nm in dirents(e.block(b), e.inodes) or ():
                        if ft == 2 and nm not in (".", ".."):
                            owner.setdefault(b, ino)
                            names[c].append((0, b, nm))
        except ValueError:
            pass

    def path(ino, seq):
        parts, seen = [], set()
        while ino != 2 and ino not in seen and len(parts) < 64:
            seen.add(ino)
            c = names.get(ino)
            if not c:
                parts.append(f"inode_{ino}")
                break
            # Nama dari transaksi terdekat, supaya inode yang dipakai ulang tidak tertukar namanya.
            _, blk, nm = min(c, key=lambda x: (abs(x[0] - seq), -x[0]))
            parts.append(nm)
            ino = owner.get(blk)
            if ino is None:
                parts.append("folder_tidak_diketahui")
                break
        return "/" + "/".join(reversed(parts))

    starts = [r[0] for r in v.alloc or ()]
    for (ino, gen), (seq, i) in sorted(copies.items()):
        if i[1] >> 4 != 8:
            continue
        cur = e.inode(ino)
        if cur[100:104] == gen and struct.unpack("<H", cur[26:28])[0]:
            continue  # file ini masih aktif
        size = struct.unpack("<I", i[4:8])[0] | struct.unpack("<I", i[108:112])[0] << 32
        at, ct, mt = struct.unpack("<III", i[8:20])
        times = {"atime": at, "ctime": ct, "mtime": mt}
        if e.isz >= 160:
            times["crtime"] = struct.unpack("<I", i[144:148])[0]
        r = F.Deleted(v, path(ino, seq), ino, size, "utuh", "", times, method="jurnal")
        try:
            m = blockmap(i)
        except (ValueError, struct.error) as x:
            r.status, r.note = "metadata_saja", str(x)
            yield r
            continue
        r.reader = _reader(src, e, m, size)
        total = bad = 0
        for lb, p, n in m:
            fo, po = lb * e.bs, e.b + p * e.bs
            ln = min(n * e.bs, size - fo)
            if ln <= 0:
                continue
            r.runs.append((fo, po, ln))
            total += ln
            for s, z in F._overlap(v.alloc or (), starts, po, po + ln):
                r.holes.append((fo + s - po, z - s))
                bad += z - s
        if not total:
            r.status, r.note = "metadata_saja", "tidak ada blok data di salinan jurnal"
        elif bad >= total:
            r.status, r.note = "tertimpa", "semua blok sudah dipakai file lain"
        elif bad:
            r.status, r.note = "sebagian", f"{bad} dari {total} byte sudah dipakai file lain"
        yield r


def _reader(src, e, m, size):
    def read(off, n):
        n = min(n, size - off)
        buf = bytearray(n)
        for lb, p, c in m:
            s, z = max(off, lb * e.bs), min(off + n, (lb + c) * e.bs)
            if s < z:
                buf[s - off:z - off] = src.read(e.b + p * e.bs + s - lb * e.bs, z - s)
        return bytes(buf)
    return read
