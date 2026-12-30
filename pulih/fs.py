"""Filesystem: partisi, peta alokasi, dan pemulihan entri terhapus lewat The Sleuth Kit."""
import bisect
import re
import struct
from array import array
from dataclasses import dataclass, field

try:
    import pytsk3
except ImportError:
    pytsk3 = None

MB = 1024 * 1024


@dataclass
class Volume:
    index: int
    offset: int
    size: int
    desc: str
    fstype: str = ""
    fs: object = None
    encrypted: str = ""
    alloc: list = None  # rentang byte absolut yang teralokasi; None = tidak diketahui
    note: str = ""
    cluster: int = 4096


@dataclass
class Deleted:
    volume: Volume
    path: str
    inode: int
    size: int
    status: str
    note: str = ""
    times: dict = field(default_factory=dict)
    file: object = None
    attr: object = None
    runs: list = field(default_factory=list)  # (offset file, offset fisik, panjang)
    holes: list = field(default_factory=list)  # (offset file, panjang) yang kini milik file lain
    stream: str = ""
    method: str = "filesystem"
    reader: object = None  # pembaca isi khusus (jurnal ext)


def _img(src):
    class Img(pytsk3.Img_Info):
        def __init__(self):
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def read(self, off, n):
            return src.read(off, n)

        def get_size(self):
            return src.size

        def close(self):
            pass

    return Img()


def encryption(src, off):
    h = src.read(off, 512)
    if h[3:11] == b"-FVE-FS-":
        return "BitLocker"
    if h[:6] == b"LUKS\xba\xbe":
        return "LUKS"
    return ""


def volumes(src):
    if not pytsk3:
        return []
    img = _img(src)
    parts = []
    if not _open(img, 0) and not encryption(src, 0):
        try:
            vs = pytsk3.Volume_Info(img)
            bs = vs.info.block_size
            for p in vs:
                if int(p.flags) & int(pytsk3.TSK_VS_PART_FLAG_ALLOC):
                    parts.append((p.start * bs, p.len * bs, p.desc.decode("utf-8", "replace")))
        except OSError:
            pass
    out = []
    for i, (off, size, desc) in enumerate(parts or [(0, src.size, "tanpa tabel partisi")]):
        v = Volume(i, off, min(size, src.size - off), desc)
        v.encrypted = encryption(src, off)
        v.fs = None if v.encrypted else _open(img, off)
        if v.fs:
            v.fstype = _fsname(v.fs.info.ftype)
            v.cluster = _cluster(src, v)
            try:
                v.alloc = allocated(src, v)
            except (struct.error, OSError, ValueError, IndexError, ZeroDivisionError) as e:
                v.note = f"peta alokasi gagal dibaca: {e}"
        out.append(v)
    return out


def _cluster(src, v):
    h = src.read(v.offset, 512)
    if v.fstype.startswith("fat"):
        return max(512, struct.unpack("<H", h[11:13])[0] * h[13])
    if v.fstype == "exfat":
        return 1 << (h[108] + h[109])
    return max(512, v.fs.info.block_size)


def _fsname(t):
    for n in dir(pytsk3):
        if n.startswith("TSK_FS_TYPE_") and not n.endswith(("_DETECT", "_ENUM")) and int(getattr(pytsk3, n)) == int(t):
            return n[12:].lower()
    return f"tsk-{int(t)}"


def _open(img, off):
    try:
        return pytsk3.FS_Info(img, offset=off)
    except OSError:
        return None


# --- Peta alokasi -----------------------------------------------------------

def merge(ranges):
    out = []
    for s, e in sorted(ranges):
        if out and s <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e)
        elif e > s:
            out.append([s, e])
    return [tuple(x) for x in out]


def invert(ranges, lo, hi):
    out, p = [], lo
    for s, e in ranges:
        if s > p:
            out.append((p, min(s, hi)))
        p = max(p, e)
        if p >= hi:
            break
    if p < hi:
        out.append((p, hi))
    return out


def _bits(bm, count):
    """Rentang bit bernilai 1 (LSB lebih dulu) dalam satuan unit."""
    for m in re.finditer(rb"\xff+|[^\x00\xff]", bm[: (count + 7) // 8], re.S):
        a = m.start() * 8
        if m.group()[0] == 0xFF:
            yield a, min(m.end() * 8, count)
        else:
            for b in range(8):
                if m.group()[0] >> b & 1 and a + b < count:
                    yield a + b, a + b + 1


def _slurp(f):
    n, off, out = f.info.meta.size, 0, []
    while off < n:
        d = f.read_random(off, min(4 * MB, n - off))
        if not d:
            break
        out.append(d)
        off += len(d)
    return b"".join(out)


def allocated(src, v):
    b, t = v.offset, v.fstype
    if t == "ntfs":
        cs = v.fs.info.block_size
        return merge((b + x * cs, b + y * cs) for x, y in _bits(_slurp(v.fs.open_meta(6)), v.fs.info.block_count))
    if t in ("fat12", "fat16", "fat32"):
        return _fat(src, b, int(t[3:]))
    if t == "exfat":
        return _exfat(src, b)
    if t in ("ext2", "ext3", "ext4"):
        return _ext(src, b)
    return None


def _fat(src, b, bits):
    h = src.read(b, 512)
    bps, spc, rsv, nf, root = struct.unpack("<HBHBH", h[11:19])
    tot = struct.unpack("<H", h[19:21])[0] or struct.unpack("<I", h[32:36])[0]
    fsz = struct.unpack("<H", h[22:24])[0] or struct.unpack("<I", h[36:40])[0]
    data = rsv + nf * fsz + (root * 32 + bps - 1) // bps
    n = (tot - data) // spc
    fat = src.read(b + rsv * bps, fsz * bps)
    if bits == 32:
        ent = array("I", fat[: (n + 2) * 4])
        used = (i for i in range(2, len(ent)) if ent[i] & 0x0FFFFFFF)
    elif bits == 16:
        ent = array("H", fat[: (n + 2) * 2])
        used = (i for i in range(2, len(ent)) if ent[i])
    else:
        used = (i for i in range(2, n + 2)
                if (struct.unpack_from("<H", fat, i * 3 // 2)[0] >> (4 * (i & 1))) & 0xFFF)
    cs, base = spc * bps, b + data * bps
    out = [[b, base]]
    for i in used:
        s = base + (i - 2) * cs
        if out[-1][1] == s:
            out[-1][1] = s + cs
        else:
            out.append([s, s + cs])
    return merge(out)


def _exfat(src, b):
    h = src.read(b, 512)
    fo, _, heap, count, root = struct.unpack("<IIIII", h[80:100])
    bps, cs = 1 << h[108], 1 << (h[108] + h[109])
    base = b + heap * bps

    def chain(c):
        seen = set()
        while 2 <= c < count + 2 and c not in seen:
            seen.add(c)
            yield c
            c = struct.unpack("<I", src.read(b + fo * bps + c * 4, 4))[0]

    for c in chain(root):
        d = src.read(base + (c - 2) * cs, cs)
        for i in range(0, len(d), 32):
            if d[i] == 0x81 and not d[i + 1] & 1:  # Allocation Bitmap pertama
                first, ln = struct.unpack("<IQ", d[i + 20:i + 32])
                bm = src.read(base + (first - 2) * cs, ln)  # bitmap selalu kontigu
                return merge([(b, base)] + [(base + x * cs, base + y * cs) for x, y in _bits(bm, count)])
    raise ValueError("bitmap exFAT tidak ditemukan")


def _ext(src, b):
    s = src.read(b + 1024, 1024)
    blocks, = struct.unpack("<I", s[4:8])
    first, lbs, lcs, bpg, cpg = struct.unpack("<IIIII", s[20:40])
    incompat, ro = struct.unpack("<II", s[96:104])
    dsz = struct.unpack("<H", s[254:256])[0]
    is64 = bool(incompat & 0x80)
    if is64:
        blocks |= struct.unpack("<I", s[336:340])[0] << 32
    if incompat & 0x10:
        raise ValueError("fitur meta_bg belum didukung")
    bs = 1024 << lbs
    cs = (1024 << lcs) if ro & 0x200 else bs
    dsz = dsz if is64 and dsz >= 64 else 32
    groups = (blocks - first + bpg - 1) // bpg
    gd = src.read(b + (first + 1) * bs, groups * dsz)
    out = [(b, b + (first + 1) * bs + len(gd))]
    for g in range(groups):
        e = gd[g * dsz:(g + 1) * dsz]
        bm = struct.unpack("<I", e[:4])[0] | (struct.unpack("<I", e[32:36])[0] << 32 if dsz >= 64 else 0)
        if struct.unpack("<H", e[18:20])[0] & 2 and ro & 0x410:  # BLOCK_UNINIT: bitmap belum pernah ditulis
            continue
        start = b + (first + g * bpg) * bs
        end = b + min(blocks, first + (g + 1) * bpg) * bs
        n = (end - start + cs - 1) // cs
        out += [(start + x * cs, min(end, start + y * cs)) for x, y in _bits(src.read(b + bm * bs, bs), n)]
    return merge(out)


def unallocated(src, vols):
    """Semua rentang yang tidak diklaim file/metadata aktif, termasuk celah di luar partisi."""
    return invert(merge(r for v in vols for r in (v.alloc or ())), 0, src.size)


def _overlap(ranges, starts, s, e):
    i = max(0, bisect.bisect_right(starts, s) - 1)
    while i < len(ranges) and ranges[i][0] < e:
        a, z = max(s, ranges[i][0]), min(e, ranges[i][1])
        if a < z:
            yield a, z
        i += 1


# --- Entri terhapus ---------------------------------------------------------

def deleted(v, log=lambda *a: None):
    """Telusuri filesystem dan hasilkan setiap entri terhapus yang masih punya metadata."""
    T = pytsk3
    starts = [r[0] for r in v.alloc or ()]
    done, dirs = set(), set()
    stack = [("", v.fs.info.root_inum, None, False)]
    while stack:
        path, inum, d, ghost = stack.pop()
        if (inum, ghost) in dirs:
            continue
        dirs.add((inum, ghost))
        try:
            d = d or v.fs.open_dir(inode=inum)
            entries = list(d)
        except OSError as e:
            log(f"Direktori {path or '/'} tidak terbaca: {e}")
            continue
        for f in entries:
            nm = f.info.name
            if not nm or not nm.name or nm.name in (b".", b".."):
                continue
            name = nm.name.decode("utf-8", "replace")
            meta_seq = nm.meta_seq
            full = f"{path}/{name}"
            gone = bool(int(nm.flags) & int(T.TSK_FS_NAME_FLAG_UNALLOC))
            m = f.info.meta
            if not m and nm.meta_addr:
                # TSK tidak menautkan metadata bila nomor urutnya berubah (selalu terjadi saat hapus di NTFS).
                try:
                    f = v.fs.open_meta(inode=nm.meta_addr)
                    m = f.info.meta
                except OSError:
                    pass
            reused = False
            if gone and m:
                reused = bool(int(m.flags) & int(T.TSK_FS_META_FLAG_ALLOC))
                if v.fstype == "ntfs":  # nomor urut MFT naik satu saat file dihapus
                    reused = reused or m.seq not in (meta_seq, meta_seq + 1)
            isdir = (m and m.type == T.TSK_FS_META_TYPE_DIR) or \
                    (m and m.type == T.TSK_FS_META_TYPE_VIRT_DIR) or nm.type == T.TSK_FS_NAME_TYPE_DIR
            if isdir:
                if m and not reused:
                    try:
                        stack.append((full, m.addr, f.as_directory(), gone))
                    except OSError as e:
                        log(f"Direktori {full} tidak terbaca: {e}")
                continue
            orphan = path.startswith("/$OrphanFiles")
            # Indeks NTFS bisa masih memuat nama yang MFT-nya sudah dibebaskan.
            stale = m and int(m.flags) & int(T.TSK_FS_META_FLAG_UNALLOC)
            if not gone and not orphan and not stale:
                continue
            if not m or reused:
                key = ("n", full, nm.meta_addr)
                if key not in done:
                    done.add(key)
                    yield Deleted(v, full, nm.meta_addr, 0, "nama_saja",
                                  "slot metadata sudah dipakai file lain" if reused else "metadata tidak ada lagi")
                continue
            if m.type not in (T.TSK_FS_META_TYPE_REG, T.TSK_FS_META_TYPE_UNDEF):
                continue
            yield from _streams(v, f, full, m, done, starts)


def _streams(v, f, full, m, done, starts):
    T = pytsk3
    times = {k: getattr(m, k) for k in ("mtime", "atime", "ctime", "crtime") if getattr(m, k, 0)}
    ntfs = v.fstype == "ntfs"
    found = False
    try:
        attrs = list(f)
    except OSError:
        attrs = []
    for a in attrs:
        i = a.info
        if ntfs and i.type != T.TSK_FS_ATTR_TYPE_NTFS_DATA:
            continue
        if not ntfs and i.type not in (T.TSK_FS_ATTR_TYPE_DEFAULT, T.TSK_FS_ATTR_TYPE_UNIX_EXTENT,
                                       T.TSK_FS_ATTR_TYPE_HFS_DATA, T.TSK_FS_ATTR_TYPE_APFS_DATA):
            continue
        found = True
        key = (m.addr, int(i.type), i.id)
        if key in done:
            continue
        done.add(key)
        nm = i.name
        stream = nm.decode("utf-8", "replace") if ntfs and nm and nm != b"$Data" else ""
        r = Deleted(v, full, m.addr, i.size, "utuh", "", times, f, a, stream=stream)
        fl = int(i.flags)
        if not i.size:
            r.status, r.note = "metadata_saja", "ukuran 0; pada ext4 penunjuk blok memang dihapus, coba carving"
        elif fl & int(T.TSK_FS_ATTR_NONRES):
            bs = v.fs.info.block_size
            total = bad = 0
            for run in a:
                if int(run.flags) & (int(T.TSK_FS_ATTR_RUN_FLAG_SPARSE) | int(T.TSK_FS_ATTR_RUN_FLAG_FILLER)):
                    continue
                fo, po, ln = run.offset * bs, v.offset + run.addr * bs, run.len * bs
                ln = min(ln, i.size - fo) if not fl & int(T.TSK_FS_ATTR_COMP) else ln
                if ln <= 0:
                    continue
                r.runs.append((fo, po, ln))
                total += ln
                for s, e in _overlap(v.alloc or (), starts, po, po + ln):
                    r.holes.append((fo + s - po, e - s))
                    bad += e - s
            if not total:
                r.status, r.note = "metadata_saja", "lokasi blok data tidak ada lagi, coba carving"
            elif bad >= total:
                r.status, r.note = "tertimpa", "semua blok sudah dipakai file lain"
            elif bad:
                r.status = "sebagian"
                r.note = f"{bad} dari {total} byte sudah dipakai file lain"
            elif v.alloc is None:
                r.note = "status timpa tidak dapat diperiksa pada filesystem ini"
            if fl & int(T.TSK_FS_ATTR_COMP) and r.status == "sebagian":
                r.holes = []
                r.note += "; terkompresi, bagian rusak tidak dinolkan"
        if fl & int(T.TSK_FS_ATTR_ENC):
            r.note = (r.note + "; " if r.note else "") + "terenkripsi EFS, disalin apa adanya"
        yield r
    if ntfs and m.addr < 24:  # slot MFT cadangan sistem, bukan file terhapus
        return
    if not found and (m.addr, 0, 0) not in done:
        done.add((m.addr, 0, 0))
        yield Deleted(v, full, m.addr, m.size, "metadata_saja", "penunjuk blok tidak ada lagi, coba carving", times)


def fat_guess(src, v, items):
    """FAT menghapus rantai cluster, jadi TSK menganggap file terhapus selalu berurutan.

    Bila rentang itu menabrak awal file terhapus lain, susun ulang: file yang muat tanpa tabrakan menempati
    clusternya dulu, lalu sisanya mengambil cluster bebas berikutnya. Hasilnya dugaan dan ditandai begitu.
    """
    cl = v.cluster
    live = [d for d in items if d.runs and d.status in ("utuh", "sebagian") and d.size]
    first = {}
    for d in live:
        first.setdefault(d.runs[0][1], d)
    need = lambda d: -(-d.size // cl)
    span = lambda d: [d.runs[0][1] + k * cl for k in range(need(d))]
    taken, clash = set(first), []
    for d in live:
        if need(d) > 1 << 20:
            continue
        (clash.append(d) if any(c in first for c in span(d)[1:]) else taken.update(span(d)))
    for d in live:
        if need(d) > 1:
            d.note = "; ".join(x for x in (d.note, "FAT: cluster diasumsikan berurutan") if x)
    starts = [r[0] for r in v.alloc or ()]
    out, end = [], v.offset + v.size
    for d in sorted(clash, key=lambda d: d.runs[0][1]):
        got, c = [d.runs[0][1]], d.runs[0][1] + cl
        while len(got) < need(d) and c + cl <= end and c - got[0] < 64 * MB + need(d) * cl:
            if c not in taken and not any(_overlap(v.alloc or (), starts, c, c + cl)):
                got.append(c)
            c += cl
        d.note = "; ".join(x for x in (d.note, "berbagi cluster dengan file terhapus lain, mungkin terfragmentasi") if x)
        if len(got) < need(d):
            continue
        taken.update(got)
        g = Deleted(v, d.path, d.inode, d.size, "dugaan", "susunan cluster diperkirakan dari posisi file terhapus lain",
                    d.times, method="filesystem")
        g.runs = [(k * cl, c, min(cl, d.size - k * cl)) for k, c in enumerate(got)]

        def read(off, n, got=got, size=d.size):
            n, buf = min(n, size - off), bytearray()
            while len(buf) < n:
                k, o = divmod(off + len(buf), cl)
                buf += src.read(got[k] + o, min(cl - o, n - len(buf)))
            return bytes(buf)
        g.reader = read
        out.append(g)
    return items + out


def content(d):
    """Isi file terhapus; blok yang kini milik file lain diganti nol."""
    i, off = d.attr.info if d.attr else None, 0
    while off < d.size:
        n = min(MB, d.size - off)
        b = d.reader(off, n) if d.reader else d.file.read_random(off, n, i.type, i.id)
        if not b:
            raise OSError(f"pembacaan berhenti pada byte {off} dari {d.size}")
        if d.holes:
            b = bytearray(b)
            for s, n in d.holes:
                x, y = max(s, off), min(s + n, off + len(b))
                if x < y:
                    b[x - off:y - off] = bytes(y - x)
        yield bytes(b)
        off += len(b)
