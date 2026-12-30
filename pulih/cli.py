import argparse
import collections
import itertools
import os
import platform
import sys
import time

from . import __version__, fs, journal, report
from .sandi.cli import add_parser as _add_sandi
from .carve import carve
from .case import Case, iso, safe_name, verify
from .check import Checker
from .formats import EXT_GROUP, GROUPS, sniff
from .reassemble import rebuild
from .source import CHUNK, ExtentSource, SourceError, hash_source, open_source


def human(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


class Bar:
    def __init__(self, label):
        self.label, self.t, self.last = label, time.monotonic(), 0

    def __call__(self, done, total):
        t = time.monotonic()
        if not sys.stderr.isatty() or (t - self.last < 0.3 and done < total):
            return
        self.last = t
        sys.stderr.write(f"\r{self.label}: {done * 100 // total}% dari {human(total)}, "
                         f"{human(done / max(t - self.t, .001))}/s   " + ("\n" if done >= total else ""))


def types_arg(s):
    out = []
    for t in s.lower().split(","):
        t = EXT_GROUP.get(t.strip(), t.strip())
        if t not in GROUPS:
            raise argparse.ArgumentTypeError(f"format '{t}' tidak dikenal; pilihan: {', '.join(GROUPS)}")
        out.append(t)
    return out


def size_arg(s):
    m = {"K": 10, "M": 20, "G": 30, "T": 40}.get(s[-1:].upper())
    n = int(s[:-1]) << m if m else int(s)
    if n <= 0:
        raise argparse.ArgumentTypeError("ukuran harus lebih dari 0")
    return n


def check_output(src, out):
    """Tolak menulis hasil ke device yang sedang dipulihkan."""
    if not src.is_device or not sys.platform.startswith("linux"):
        return
    p = os.path.abspath(out)
    while not os.path.exists(p):
        p = os.path.dirname(p)
    dev, rdev = os.stat(p).st_dev, os.stat(src.path).st_rdev

    def disk(d):
        r = os.path.realpath(f"/sys/dev/block/{os.major(d)}:{os.minor(d)}")
        return os.path.dirname(r) if os.path.exists(os.path.join(r, "partition")) else r

    if dev == rdev or (os.major(dev) and disk(dev) == disk(rdev)):
        raise SourceError("Folder hasil berada di disk sumber. Menulis di sana dapat menimpa data yang ingin dipulihkan")


def device_warnings(src, log):
    if not src.is_device or not sys.platform.startswith("linux"):
        return
    real = os.path.realpath(src.path)
    try:
        with open(f"/sys/dev/block/{os.major(os.stat(real).st_rdev)}:{os.minor(os.stat(real).st_rdev)}/ro") as f:
            if f.read().strip() != "1":
                log("PERINGATAN: device tidak dalam mode read-only. Pakai write blocker atau `blockdev --setro`, "
                    "lebih baik lagi buat image dulu", True)
        with open("/proc/mounts") as f:
            for line in f:
                dev, mnt = line.split()[:2]
                if os.path.realpath(dev).startswith(real):
                    log(f"PERINGATAN: {dev} sedang ter-mount di {mnt}; isinya dapat berubah selama proses", True)
    except OSError:
        pass


def show_volumes(vols, emit):
    for v in vols:
        kind = f"TERENKRIPSI ({v.encrypted})" if v.encrypted else v.fstype or "filesystem tidak dikenali"
        used = "" if v.alloc is None else f", teralokasi {human(sum(e - s for s, e in v.alloc))}"
        emit(f"  Volume {v.index}: {kind}, offset {v.offset}, {human(v.size)}{used} [{v.desc}]"
             + (f" ({v.note})" if v.note else ""))
        if v.encrypted:
            emit("    Pulih tidak membuka enkripsi. Buat image dari volume yang sudah dibuka secara sah.")


def cmd_info(a):
    src = open_source(a.source, lambda m, *_: print(m, file=sys.stderr))
    print(f"{src.path}: {src.kind}, {human(src.size)} ({src.size} byte), {len(src.files)} file")
    for k, h in src.stored_hashes.items():
        print(f"  Hash tersimpan {k}: {h}")
    if not fs.pytsk3:
        print("  pytsk3 belum terpasang; filesystem tidak dibaca")
    show_volumes(fs.volumes(src), print)
    return 0


def run_undelete(case, src, vols, a):
    for v in vols:
        if not v.fs:
            continue
        root = f"v{v.index}_{v.fstype}"
        found = [fs.deleted(v, case.log)]
        if v.fstype in ("ext3", "ext4"):
            found.insert(0, journal.recover(src, v, lambda m: case.log(m, True)))
        if v.fstype.startswith("fat"):
            found = [fs.fat_guess(src, v, list(found[0]))]
        journaled = set()
        for d in itertools.chain(*found):
            if d.method == "jurnal":
                journaled.add(d.inode)
            elif d.status == "metadata_saja" and d.inode in journaled:
                continue  # sudah dijelaskan oleh hasil jurnal
            info = dict(metode=d.method, status=d.status, path_asli=d.path + (f":{d.stream}" if d.stream else ""),
                        inode=d.inode, volume=v.index, catatan=d.note, jumlah_fragmen=len(d.runs) or "",
                        offset_sumber=d.runs[0][1] if d.runs else "",
                        **{k + "_utc": iso(t) for k, t in d.times.items()})
            if d.status not in ("utuh", "sebagian", "dugaan"):
                case.record(ukuran=d.size, **info)
                continue
            if d.size > a.max_size:
                info["status"], info["catatan"] = "dilewati", "melebihi --max-size"
                case.record(ukuran=d.size, **info)
                continue
            parts = [safe_name(p) for p in d.path.strip("/").split("/")]
            if len(parts) > 12:
                parts = parts[:6] + ["_"] + parts[-5:]
            parts[-1] = f"{d.inode}_{parts[-1]}" + (f"_ads_{safe_name(d.stream, 60)}" if d.stream else "")
            rel = ["terhapus", root] + parts
            gen = fs.content(d)
            head = b""
            try:
                head = next(gen)
            except (StopIteration, OSError) as e:
                info["status"], info["catatan"] = "gagal", str(e)
                case.record(ukuran=d.size, **info)
                continue
            kind = sniff(head)
            ext = os.path.splitext(parts[-1])[1][1:].lower()
            want = EXT_GROUP.get(ext, ext)
            damaged = ""
            if want in GROUPS and kind != want:
                info["catatan"] = "; ".join(x for x in (d.note, f"isi tidak cocok dengan ekstensi .{ext}") if x)
                if not kind and d.status == "utuh":
                    info["status"], damaged = "meragukan", "header file hilang"
            total = sum(r[2] for r in d.runs)
            good = 100.0
            if d.status == "sebagian":
                damaged = "sebagian isi sudah ditimpa"
                good = round(100 - min(total, sum(h[1] for h in d.holes)) * 100 / total, 1) if d.holes else 0.0
                good = min(good, 99.9)

            def chunks():
                yield head
                yield from gen

            case.save(rel, chunks(), kind, good, damaged, jenis=kind or ext, **info)


def run_carve(case, src, vols, a, progress=None):
    known = [v for v in vols if v.alloc is not None]
    if a.scope == "unalloc" and known:
        r = ExtentSource(src, fs.unallocated(src, vols))
        case.log(f"Carving ruang tak teralokasi: {human(r.size)} dalam {len(r.ext)} rentang", True)
    else:
        r = ExtentSource(src, [(0, src.size)])
        case.log(f"Carving seluruh sumber: {human(r.size)}", True)
    if not r.size:
        return
    def cluster(off):
        if a.cluster:
            return a.cluster
        phys = r.segments(off, 1)[0][0]
        return next((v.cluster for v in vols if v.fs and v.offset <= phys < v.offset + v.size), 4096)

    budget, gap, total = (180, 1 << 30, 8 * 3600) if a.deep else (15, 32 << 20, 900)
    spent, skipped, joined = 0.0, 0, 0

    def join(off, group, foots):
        nonlocal spent, skipped, joined
        if group not in ("jpg", "png", "zip"):
            return None
        if spent >= total:
            skipped += 1
            return None
        t = time.monotonic()
        got = rebuild(r, off, group, foots, cluster(off), gap, min(budget, total - spent), a.max_size)
        spent += time.monotonic() - t
        joined += bool(got)
        return got

    for parts, f in carve(r, a.types, a.align, a.max_size, progress or Bar("Memindai"), None if a.no_join else join):
        view = ExtentSource(r, parts)
        seg = []
        for x in (s for p, e in parts for s in r.segments(p, e - p)):
            if seg and sum(seg[-1]) == x[0]:
                seg[-1] = (seg[-1][0], seg[-1][1] + x[1])
            else:
                seg.append(x)
        note = f.note
        if len(seg) > 1:
            where = " + ".join(f"{o}:{n}" for o, n in seg[:20])
            note = "; ".join(x for x in (note, f"disambung dari {len(seg)} bagian (offset:panjang) {where}") if x)

        def chunks():
            p = 0
            while p < view.size:
                d = view.read(p, CHUNK)
                yield d
                p += len(d)

        case.save(["carving", f.ext, f"{seg[0][0]:014d}.{f.ext}"], chunks(), EXT_GROUP.get(f.ext, f.ext),
                  damaged=f.note or "struktur putus" if f.confidence == "partial" else "", keep_dup=False,
                  metode="carving", status=f.confidence, jenis=f.ext, offset_sumber=seg[0][0],
                  jumlah_fragmen=len(seg), catatan=note if f.confidence != "partial" or len(seg) > 1 else "")
    if joined or skipped:
        case.log(f"Penyambungan fragmen: {joined} file berhasil, {skipped} dilewati karena batas waktu", True)


def cmd_recover(a):
    src = open_source(a.source)
    check_output(src, a.output)
    inp = {os.path.realpath(p) for p in src.files}
    if os.path.realpath(a.output) in inp:
        raise SourceError("Folder hasil sama dengan sumber")
    case = Case(a.output, {"alat": f"pulih {__version__}", "python": platform.python_version(),
                           "sistem": platform.platform(), "pytsk3": fs.pytsk3.TSK_VERSION_STR if fs.pytsk3 else None,
                           "perintah": sys.argv[1:], "nomor_kasus": a.case, "nomor_bukti": a.evidence,
                           "pemeriksa": a.examiner, "sumber": os.path.abspath(a.source), "jenis_sumber": src.kind,
                           "ukuran_sumber": src.size}, Checker())
    src.log = case.log
    code = 0
    try:
        case.log(f"pulih {__version__} {a.cmd}: {src.path} ({src.kind}, {src.size} byte)")
        case.log(f"Kasus={a.case} Bukti={a.evidence} Pemeriksa={a.examiner}")
        device_warnings(src, case.log)
        before = None
        if not a.no_source_hash:
            before = hash_source(src, Bar("Hash sumber"))
            case.meta["hash_sumber_awal"] = before
            for k, h in before.items():
                case.log(f"Hash sumber {k}: {h}")
            for k, h in src.stored_hashes.items():
                ok = before.get(k) == h
                case.meta["hash_e01_cocok"] = ok and case.meta.get("hash_e01_cocok", True)
                case.log(f"Hash {k} tersimpan di E01 " + ("COCOK" if ok else f"TIDAK COCOK ({h})"), True)
                code = code if ok else 3
        vols = fs.volumes(src)
        if not fs.pytsk3:
            case.log("PERINGATAN: pytsk3 tidak terpasang; hanya carving seluruh sumber yang tersedia", True)
        show_volumes(vols, lambda m: case.log(m, True))
        case.meta["volume"] = [{"indeks": v.index, "offset": v.offset, "ukuran": v.size, "jenis": v.fstype,
                                "enkripsi": v.encrypted, "catatan": v.note} for v in vols]
        if a.cmd in ("recover", "undelete"):
            run_undelete(case, src, vols, a)
        if a.cmd in ("recover", "carve"):
            run_carve(case, src, vols, a)
        if before:
            same = hash_source(src, Bar("Verifikasi sumber")) == before
            case.meta["sumber_tidak_berubah"] = same
            case.log("Hash sumber sesudah proses " + ("SAMA" if same else "BERBEDA: sumber berubah selama proses"), True)
            code = code if same else 3
    except BaseException as e:
        case.meta["galat"] = f"{type(e).__name__}: {e}"
        case.log(f"BERHENTI: {type(e).__name__}: {e}")
        raise
    finally:
        case.meta["sektor_rusak"] = src.bad
        case.checker.close()
        if os.path.exists(tmp := os.path.join(case.out, "sementara.tmp")):
            os.unlink(tmp)
        c = collections.Counter(r["tingkat"] or "tanpa isi" for r in case.items)
        case.meta["ringkasan"] = dict(c)
        case.finish()
        rp = None
        try:
            rp = report.build(case.out, thumbs=not a.no_thumbnails)
        except Exception as e:
            print(f"Laporan HTML gagal dibuat: {e}", file=sys.stderr)
        print(f"{sum(1 for r in case.items if r['file'])} file ditulis ke {case.out}")
        if rp:
            print(f"  laporan: {rp}")
        for k, label in (("teruji", "teruji utuh (keutuhan 99-100%)"), ("belum_teruji", "terbaca, belum bisa dibuktikan"),
                         ("rusak", "rusak atau tidak lengkap"), ("duplikat", "duplikat, tidak ditulis ulang"),
                         ("tanpa isi", "hanya nama/metadata, isi tidak ada")):
            if c[k]:
                print(f"  {c[k]:>6}  {label}")
        if src.bad:
            print(f"  {sum(n for _, n in src.bad)} byte pada sektor rusak diisi nol (lihat audit.log)")
        src.close()
    return code


def cmd_report(a):
    rp = report.build(a.output, thumbs=not a.no_thumbnails)
    print(f"Laporan ditulis: {rp}")
    return 0


def cmd_verify(a):
    n, bad = verify(a.output)
    for b in bad:
        print(b)
    print(f"{n - len(bad)} dari {n} file cocok dengan manifest")
    return 1 if bad else 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="pulih", description="Recovery data forensik dari image atau device (hanya-baca)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("info", help="tampilkan partisi dan filesystem")
    s.add_argument("source")
    s.set_defaults(fn=cmd_info)
    for name, h in (("recover", "undelete lalu carving (disarankan)"),
                    ("undelete", "pulihkan entri terhapus dari metadata filesystem"),
                    ("carve", "pulihkan berdasarkan isi file")):
        s = sub.add_parser(name, help=h)
        s.add_argument("source", help="image (.dd/.img/.001/.E01) atau block device")
        s.add_argument("-o", "--output", required=True, help="folder hasil baru, di disk lain")
        s.add_argument("--case", default="", help="nomor kasus")
        s.add_argument("--evidence", default="", help="nomor barang bukti")
        s.add_argument("--examiner", default="", help="nama pemeriksa")
        s.add_argument("--max-size", type=size_arg, default=4 << 30, help="ukuran maksimum per file, mis. 500M (default 4G)")
        s.add_argument("--no-source-hash", action="store_true", help="lewati hash sumber (lebih cepat, bukan untuk bukti)")
        s.add_argument("--no-thumbnails", action="store_true", help="jangan buat thumbnail di laporan HTML")
        if name != "undelete":
            s.add_argument("--types", type=types_arg, default=GROUPS, help="mis. jpg,pdf,docx (default semua)")
            s.add_argument("--scope", choices=("unalloc", "all"), default="unalloc",
                           help="unalloc: hanya ruang kosong (default); all: seluruh sumber")
            s.add_argument("--align", type=int, choices=(1, 512, 4096), default=512,
                           help="kelipatan offset awal file; 1 = cari di setiap byte")
            s.add_argument("--deep", action="store_true",
                           help="penyambungan fragmen lebih gigih: jarak sampai 1 GB, 3 menit per file, total 8 jam")
            s.add_argument("--no-join", action="store_true", help="jangan mencoba menyambung fragmen")
            s.add_argument("--cluster", type=size_arg, help="ukuran cluster untuk penyambungan bila filesystem hilang")
        s.set_defaults(fn=cmd_recover)
    _add_sandi(sub)
    s = sub.add_parser("verify", help="cek ulang hash hasil terhadap laporan")
    s.add_argument("output")
    s.set_defaults(fn=cmd_verify)
    s = sub.add_parser("report", help="buat ulang laporan HTML dari folder hasil")
    s.add_argument("output", help="folder hasil yang berisi report.json")
    s.add_argument("--no-thumbnails", action="store_true")
    s.set_defaults(fn=cmd_report)
    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except KeyboardInterrupt:
        print("Dihentikan pengguna; hasil sejauh ini tetap tercatat", file=sys.stderr)
        return 130
    except (SourceError, OSError) as e:
        print(f"Galat: {e}", file=sys.stderr)
        return 2
