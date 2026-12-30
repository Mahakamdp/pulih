import csv
import hashlib
import io
import json
import os
import random
import re
import shutil
import sqlite3
import struct
import subprocess
import zipfile
import zlib

import pytest

from pulih import fs, source
from pulih.case import safe_name
from pulih.cli import main
from pulih.formats import SIGNATURES

rnd = random.Random(7)
need = lambda *t: pytest.mark.skipif(not all(map(shutil.which, t)), reason=f"butuh {t}")


def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))


def png(n=3000):
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", bytes(13)) + chunk(b"IDAT", rnd.randbytes(n)) + chunk(b"IEND", b"")


def jpg(n=9000):
    body = rnd.randbytes(n).replace(b"\xff", b"\xfe")
    thumb = b"\xff\xd8\xff\xd9"  # thumbnail tertanam tidak boleh mengakhiri file
    return (b"\xff\xd8\xff\xe1" + struct.pack(">H", len(thumb) + 2) + thumb + b"\xff\xc0\x00\x04ab"
            + b"\xff\xda\x00\x04ab" + body + b"\xff\x00\xff\xd1" + body[:99] + b"\xff\xd9")


def docx(n=5000):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("[Content_Types].xml", "x")
        z.writestr("word/document.xml", rnd.randbytes(n))
    return b.getvalue()


def pdf(updates=1):
    d = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n"
    for _ in range(updates):
        d += b"startxref\n9\n%%EOF\n2 0 obj\n<<>>\nendobj\n"
    return d + b"startxref\n9\n%%EOF\n"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pad(b, n=512):
    return b + bytes(-len(b) % n)


def run(tmp_path, img, *args, cmd="recover", rc=0):
    out = tmp_path / f"out{len(os.listdir(tmp_path))}"
    assert main([cmd, str(img), "-o", str(out), *args]) == rc
    return out, json.loads((out / "report.json").read_text())


def by_sha(rep, data):
    return [r for r in rep["hasil"] if r["sha256"] == sha(data)]


def write(tmp_path, data, name="a.dd"):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_carve_exact_sizes_and_source_unchanged(tmp_path):
    files = [png(), jpg(), docx(), pdf(3)]
    img = write(tmp_path, bytes(1024) + b"".join(pad(f) + rnd.randbytes(1024) for f in files))
    before = img.read_bytes()
    out, rep = run(tmp_path, img)
    for f in files:
        assert by_sha(rep, f)
    assert img.read_bytes() == before
    assert rep["kasus"]["sumber_tidak_berubah"] is True
    assert rep["kasus"]["hash_sumber_awal"]["sha256"] == sha(before)
    assert main(["verify", str(out)]) == 0


def test_verify_detects_change(tmp_path):
    out, rep = run(tmp_path, write(tmp_path, pad(png())))
    with open(out / rep["hasil"][0]["file"], "ab") as f:
        f.write(b"x")
    assert main(["verify", str(out)]) == 1


def test_damaged_files_are_partial_not_valid(tmp_path):
    p, j, d = bytearray(png(9000)), jpg(20000), bytearray(docx(9000))
    p[4000:4100] = bytes(100)
    d[4000:4100] = bytes(100)
    img = write(tmp_path, pad(bytes(p)) + pad(bytes(d)) + j[:10240] + bytes(300000))
    _, rep = run(tmp_path, img, "--no-source-hash")
    assert {r["jenis"] for r in rep["hasil"]} >= {"docx", "jpg"}
    assert all(r["tingkat"] == "rusak" and r["file"].startswith("3_rusak/") for r in rep["hasil"])


def test_consecutive_archives_not_merged(tmp_path):
    a, b = docx(), docx()
    _, rep = run(tmp_path, write(tmp_path, pad(a[:4096]) + pad(b)))
    assert by_sha(rep, b) and len([r for r in rep["hasil"] if r["file"]]) == 1


def test_align_1_finds_unaligned(tmp_path):
    f = png()
    img = write(tmp_path, b"abc" + f + bytes(100))
    assert not by_sha(run(tmp_path, img)[1], f)
    assert by_sha(run(tmp_path, img, "--align", "1")[1], f)


def test_types_filter(tmp_path):
    img = write(tmp_path, pad(png()) + pad(jpg()))
    _, rep = run(tmp_path, img, "--types", "jpeg", cmd="carve")
    assert [r["jenis"] for r in rep["hasil"]] == ["jpg"]


def test_header_across_scan_chunk(tmp_path, monkeypatch):
    monkeypatch.setattr("pulih.carve.CHUNK", 1000)
    files = [png(), docx(), pdf()]
    _, rep = run(tmp_path, write(tmp_path, b"".join(map(pad, files))))
    assert all(len(by_sha(rep, f)) == 1 for f in files)


def test_validators_survive_garbage(tmp_path):
    base = [png(), jpg(), docx(), pdf()]
    blob = b""
    for _ in range(400):
        for _, m, pos, _ in SIGNATURES:
            blob += pad(bytes(pos) + m + rnd.randbytes(rnd.randrange(600)))
        b = bytearray(rnd.choice(base))
        for _ in range(20):
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        blob += pad(bytes(b[: rnd.randrange(len(b))]))
    run(tmp_path, write(tmp_path, blob), "--no-source-hash")


def test_split_raw_and_missing_segment(tmp_path):
    f = png(5000)
    data = pad(f) + bytes(2048)
    for i in range(3):
        write(tmp_path, data[i * 2600:(i + 1) * 2600 if i < 2 else None], f"x.00{i + 1}")
    _, rep = run(tmp_path, tmp_path / "x.001")
    assert by_sha(rep, f)
    (tmp_path / "x.002").unlink()
    assert main(["info", str(tmp_path / "x.001")]) == 2


@need("ewfacquirestream")
def test_e01(tmp_path):
    pytest.importorskip("pyewf")
    f = png()
    data = pad(f) + bytes(65536)
    subprocess.run(["ewfacquirestream", "-t", str(tmp_path / "e")], input=data, check=True, capture_output=True)
    _, rep = run(tmp_path, tmp_path / "e.E01")
    assert by_sha(rep, f) and rep["kasus"]["hash_e01_cocok"] is True


def test_bad_sector_zero_filled(tmp_path, monkeypatch):
    img = write(tmp_path, b"\x01" * 8192)
    s = source.RawSource(str(img))
    real = os.pread

    def flaky(fd, n, off):
        if off < 2048 and off + n > 1024:
            raise OSError(5, "I/O error")
        return real(fd, n, off)
    monkeypatch.setattr(os, "pread", flaky)
    d = s.read(0, 8192)
    assert d == b"\x01" * 1024 + bytes(1024) + b"\x01" * 6144 and s.bad == [(1024, 1024)]


def test_refuses_nonempty_output(tmp_path):
    img = write(tmp_path, bytes(1024))
    (tmp_path / "o").mkdir()
    (tmp_path / "o" / "x").write_text("x")
    assert main(["carve", str(img), "-o", str(tmp_path / "o")]) == 2


def test_encrypted_volume_reported(tmp_path, capsys):
    img = write(tmp_path, b"\xeb\x58\x90-FVE-FS-" + bytes(1 << 20))
    assert main(["info", str(img)]) == 0
    assert "BitLocker" in capsys.readouterr().out


@pytest.mark.parametrize("n", ["..", "../../etc/passwd", "a\\..\\b", "CON.txt", "x\u202egpj.exe", "a\0b", "é" * 300, " ", "\ud800"])
def test_safe_name(n):
    s = safe_name(n)
    assert s and not set(s) & set('/\\\0\u202e') and s not in (".", "..") and len(s.encode()) <= 125


# --- Filesystem ---

def fat(tmp_path, mb=8, name="fat.dd"):
    p = tmp_path / name
    with open(p, "wb") as f:
        f.truncate(mb << 20)
    subprocess.run(["mkfs.vfat", "-F16", "-s2", str(p)], check=True, capture_output=True)
    return p


def m(cmd, img, *a):
    subprocess.run([cmd, "-i", str(img), *map(str, a)], check=True, capture_output=True,
                   env={**os.environ, "MTOOLS_SKIP_CHECK": "1"})


fat_tools = need("mkfs.vfat", "mcopy")


@fat_tools
def test_fat_deleted_with_names(tmp_path):
    pytest.importorskip("pytsk3")
    img, txt = fat(tmp_path), b"catatan " * 900
    m("mmd", img, "::DCIM")
    m("mcopy", img, write(tmp_path, txt, "t"), "::DCIM/catatan penting.txt")
    m("mcopy", img, write(tmp_path, b"aktif" * 99, "k"), "::aktif.txt")
    m("mcopy", img, write(tmp_path, txt[:77], "e"), "::=1+1.txt")
    m("mdel", img, "::DCIM/catatan penting.txt", "::=1+1.txt")
    out, rep = run(tmp_path, img)
    r, = by_sha(rep, txt)
    assert r["path_asli"] == "/DCIM/catatan penting.txt" and r["status"] == "utuh" and r["mtime_utc"]
    assert not any("aktif" in x["path_asli"] for x in rep["hasil"])
    assert len(list(csv.DictReader(open(out / "manifest.csv", encoding="utf-8-sig")))) == len(rep["hasil"])


@fat_tools
def test_fat_overwritten_not_presented_as_original(tmp_path):
    pytest.importorskip("pytsk3")
    img, old, new = fat(tmp_path), rnd.randbytes(20480), b"N" * 4096
    m("mcopy", img, write(tmp_path, old, "o"), "::lama.bin")
    m("mcopy", img, write(tmp_path, b"p" * 2048, "p"), "::p.bin")
    m("mdel", img, "::lama.bin")
    m("mcopy", img, write(tmp_path, new, "n"), "::baru.bin")
    out, rep = run(tmp_path, img)
    lama = [r for r in rep["hasil"] if "ama.bin" in r["path_asli"]]
    for r in lama:
        assert r["status"] != "utuh" and r["tingkat"] not in ("teruji", "belum_teruji")
        if r["file"]:
            assert r["file"].startswith("3_rusak/")
            assert b"N" * 512 not in (out / r["file"]).read_bytes()


@fat_tools
def test_fragment_joined_around_active_file(tmp_path):
    pytest.importorskip("pytsk3")
    img, f = fat(tmp_path), png(30000)
    a = write(tmp_path, b"A" * 8192, "a")
    m("mcopy", img, a, "::a1")
    m("mcopy", img, a, "::a2")
    m("mdel", img, "::a1")
    d = bytearray(img.read_bytes())
    s = source.open_source(str(img))
    v, = fs.volumes(s)
    free = fs.unallocated(s, [v])
    assert len(free) >= 2
    r = source.ExtentSource(s, free)
    p = 0
    for off, n in r.segments(0, len(f)):
        d[off:off + n] = f[p:p + n]
        p += n
    assert p == len(f) and len(r.segments(0, len(f))) == 2
    _, rep = run(tmp_path, write(tmp_path, bytes(d), "b.dd"), cmd="carve")
    assert by_sha(rep, f)[0]["jumlah_fragmen"] == 2


@fat_tools
def test_mbr_partition(tmp_path):
    pytest.importorskip("pytsk3")
    img, txt = fat(tmp_path), b"dalam partisi " * 300
    m("mcopy", img, write(tmp_path, txt, "t"), "::x.txt")
    m("mdel", img, "::x.txt")
    body = img.read_bytes()
    mbr = bytearray(1 << 20)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\0" * 3, 6, b"\0" * 3, 2048, len(body) // 512)
    mbr[510:512] = b"\x55\xaa"
    _, rep = run(tmp_path, write(tmp_path, bytes(mbr) + body, "disk.dd"))
    r, = by_sha(rep, txt)
    assert rep["kasus"]["volume"][0]["offset"] == 1 << 20 and r["offset_sumber"] > 1 << 20


@need("mkfs.exfat")
def test_exfat_deleted(tmp_path):
    pytest.importorskip("pytsk3")
    img = tmp_path / "ex.dd"
    with open(img, "wb") as f:
        f.truncate(16 << 20)
    subprocess.run(["mkfs.exfat", str(img)], check=True, capture_output=True)
    d, data = bytearray(img.read_bytes()), rnd.randbytes(9000)
    heap, _, root = struct.unpack("<III", d[88:100])
    bps, cs = 1 << d[108], 1 << (d[108] + d[109])
    at = lambda c: heap * bps + (c - 2) * cs
    d[at(1000):at(1000) + len(data)] = data
    e = at(root)
    while d[e]:
        e += 32
    name = "foto.bin"
    d[e:e + 96] = (struct.pack("<BBHHH", 0x05, 2, 0, 0x20, 0) + struct.pack("<II", 0x5A215000, 0x5A215000) + bytes(16)
                   + struct.pack("<BBBBHHQIIQ", 0x40, 3, 0, len(name), 0, 0, len(data), 0, 1000, len(data))
                   + b"\x41\0" + name.encode("utf-16le").ljust(30, b"\0"))
    img.write_bytes(d)
    _, rep = run(tmp_path, img)
    assert by_sha(rep, data)[0]["path_asli"].endswith("foto.bin")


@need("mkfs.ext4", "debugfs")
def test_ext4_carving_only_free_space(tmp_path):
    pytest.importorskip("pytsk3")
    src = tmp_path / "s"
    src.mkdir()
    keep, gone = png(), png(20000)
    (src / "keep").write_bytes(keep)
    (src / "gone").write_bytes(gone)
    img = tmp_path / "e.dd"
    subprocess.run(["mkfs.ext4", "-q", "-d", str(src), str(img), "20M"], check=True, capture_output=True)
    subprocess.run(["debugfs", "-w", "-R", "rm gone", str(img)], check=True, capture_output=True)
    _, rep = run(tmp_path, img)
    assert by_sha(rep, gone) and not by_sha(rep, keep)
    _, rep = run(tmp_path, img, "--scope", "all", cmd="carve")
    assert by_sha(rep, gone) and by_sha(rep, keep)


def test_sqlite(tmp_path):
    p = tmp_path / "c.db"
    c = sqlite3.connect(p)
    c.execute("create table t(x)")
    c.executemany("insert into t values(?)", [("pesan" * 50,)] * 500)
    c.commit()
    c.close()
    d = p.read_bytes()
    _, rep = run(tmp_path, write(tmp_path, d + rnd.randbytes(4096)))
    assert by_sha(rep, d)


# --- Keutuhan, penyambungan, jurnal ---

from PIL import Image  # noqa: E402

from pulih.check import Checker, check, grade  # noqa: E402


def photo(fmt, w=600, h=400, **k):
    im = Image.frombytes("RGB", (w // 8, h // 8), rnd.randbytes(w // 8 * (h // 8) * 3)).resize((w, h), Image.BICUBIC)
    b = io.BytesIO()
    im.save(b, fmt, **k)
    return b.getvalue()


def test_real_jpeg_graded(tmp_path):
    good = photo("JPEG", quality=92)
    bad = bytearray(good)
    bad[20480:24576] = rnd.randbytes(4096)
    for d, want in ((good, "teruji"), (bytes(bad), "rusak"), (good[:-3000], "rusak")):
        assert grade(*check(write(tmp_path, d, "x.jpg"), "jpg")) == want


def test_tiff(tmp_path):
    f = photo("TIFF")
    _, rep = run(tmp_path, write(tmp_path, pad(f) + rnd.randbytes(4096)))
    assert by_sha(rep, f)[0]["jenis"] == "tif"


@pytest.mark.parametrize("make", [lambda: docx(60000), lambda: photo("PNG"), lambda: png(60000)])
def test_checksummed_fragments_joined_and_proven(tmp_path, make):
    f = make()
    d = pad(f, 4096)
    gap = rnd.randbytes(4096 * 37)
    _, rep = run(tmp_path, write(tmp_path, d[:16384] + gap + d[16384:] + bytes(8192)), cmd="carve")
    r, = by_sha(rep, f)
    assert r["tingkat"] == "teruji" and r["jumlah_fragmen"] == 2


def test_joined_jpeg_never_claimed_proven(tmp_path):
    f = photo("JPEG", quality=95)
    d = pad(f, 4096)
    img = write(tmp_path, d[:16384] + rnd.randbytes(4096 * 9) + d[16384:] + bytes(8192))
    _, rep = run(tmp_path, img, cmd="carve")
    assert not [r for r in rep["hasil"] if r["tingkat"] == "teruji"]
    assert by_sha(rep, f)[0]["file"].startswith("2_belum_teruji/")


def test_checker_survives_missing_file_and_restarts(tmp_path):
    c = Checker(timeout=30)
    good = write(tmp_path, png(), "g.png")
    assert c(str(good), "png")[0] == 100
    c.p.kill()
    c.p.join()
    assert c(str(good), "png")[0] is None  # crash dilaporkan, bukan dianggap lolos
    assert c(str(good), "png")[0] == 100
    c.close()


def test_blind_benchmark_has_no_false_proof():
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bench"))
    import bench
    out, wrong, _ = bench.run(99, 10)
    assert wrong == []
    assert all(a == n for (mode, _), (a, n, _) in out.items() if mode == "utuh")


@need("mkfs.ext4", "mount")
def test_ext4_journal_restores_name_and_content(tmp_path):
    pytest.importorskip("pytsk3")
    img, mnt = tmp_path / "j.dd", tmp_path / "m"
    mnt.mkdir()
    subprocess.run(["mkfs.ext4", "-q", str(img), "40M"], check=True)
    if subprocess.run(["mount", "-o", "loop", str(img), str(mnt)], capture_output=True).returncode:
        pytest.skip("tidak boleh mount")
    txt, keep = b"catatan penting " * 3000, b"aktif " * 500
    try:
        (mnt / "Dokumen").mkdir()
        (mnt / "Dokumen" / "rahasia.txt").write_bytes(txt)
        (mnt / "aktif.txt").write_bytes(keep)
        os.sync()
        (mnt / "Dokumen" / "rahasia.txt").unlink()
        os.sync()
    finally:
        subprocess.run(["umount", str(mnt)], check=True)
    _, rep = run(tmp_path, img)
    r, = by_sha(rep, txt)
    assert r["path_asli"] == "/Dokumen/rahasia.txt" and r["metode"] == "jurnal"
    assert not by_sha(rep, keep)


def test_ext2_indirect_blocks_skipped(tmp_path):
    """Tabel penunjuk ext2 di tengah file harus dilewati, termasuk double indirect."""
    bs, first = 1024, 500
    f = png(400 * 1024)
    blocks = [f[i:i + bs].ljust(bs, b"\0") for i in range(0, len(f), bs)]
    table = lambda v: b"".join(struct.pack("<I", x) for x in v).ljust(bs, b"\0")
    n = len(blocks)
    a = first + 13
    dind = a + 256
    rest = n - 268
    disk = blocks[:12] + [table(range(a, a + 256))] + blocks[12:268]
    disk += [table([dind + 1]), table(range(dind + 2, dind + 2 + rest))] + blocks[268:]
    img = write(tmp_path, bytes(bs * 8) + b"".join(disk) + rnd.randbytes(bs * 8))
    _, rep = run(tmp_path, img)
    assert by_sha(rep, f)[0]["tingkat"] == "teruji"


def test_mov_without_ftyp(tmp_path):
    a = lambda t, d: struct.pack(">I4s", len(d) + 8, t) + d
    f = a(b"mdat", rnd.randbytes(5000)) + a(b"moov", a(b"mvhd", bytes(100)))
    _, rep = run(tmp_path, write(tmp_path, pad(f) + rnd.randbytes(2048)))
    assert by_sha(rep, f)


def test_html_report_with_thumbnails(tmp_path):
    from pulih import report
    f = photo("JPEG", quality=90)
    out, _ = run(tmp_path, write(tmp_path, pad(f, 512) + bytes(4096)))
    text = open(os.path.join(out, "laporan.html"), encoding="utf-8").read()
    assert "data:image/jpeg;base64," in text  # thumbnail tertanam otomatis
    assert "teruji" in text and "SHA-256" in text


def test_report_command(tmp_path):
    from pulih.cli import main
    out, _ = run(tmp_path, write(tmp_path, pad(png(), 512) + bytes(2048)))
    os.remove(os.path.join(out, "laporan.html"))
    assert main(["report", str(out), "--no-thumbnails"]) == 0
    assert os.path.exists(os.path.join(out, "laporan.html"))


def test_list_devices_returns_list_on_linux_or_empty():
    """list_devices() tidak boleh pernah melempar, platform apa pun."""
    from pulih import devices
    result = devices.list_devices()
    assert isinstance(result, list)
    for d in result:
        assert set(d) >= {"path", "model", "size", "interface", "removable"}


def test_windows_device_path_classified_as_device(tmp_path, monkeypatch):
    """Path gaya \\\\.\\PhysicalDriveN harus dikenali sebagai device walau
    stat() tidak melaporkan S_ISBLK (CRT Windows tidak punya konsep itu).

    Tidak ada device fisik asli di sandbox Linux ini, jadi os.open() untuk
    path Windows itu dialihkan ke sebuah file biasa, supaya constructor
    (termasuk _segments(), yang untuk path non-split mengembalikannya apa
    adanya) benar-benar memproses path Windows yang sama, bukan tiruannya."""
    import pulih.source as source_mod

    fake = tmp_path / "fakedrive.bin"
    fake.write_bytes(rnd.randbytes(4096))
    win_path = r"\\.\PhysicalDrive7"
    assert source_mod._segments(win_path) == [win_path]  # jalur non-split asli

    real_open = os.open
    monkeypatch.setattr(source_mod.sys, "platform", "win32")
    monkeypatch.setattr(source_mod.os, "open",
                         lambda p, *a, **k: real_open(str(fake) if p == win_path else p, *a, **k))
    src = source_mod.RawSource(win_path)
    assert src.is_device is True
    assert src.kind == "device"
    src.close()
    assert not source_mod._WIN_DEVICE_RE.match("/dev/sdb")


def test_size_hint_used_when_lseek_reports_zero(tmp_path, monkeypatch):
    """Saat lseek gagal memberi ukuran pada device Windows, size_hint dari
    WMI (lihat pulih/devices.py) harus dipakai supaya ukuran sumber tidak 0."""
    import pulih.source as source_mod

    fake = tmp_path / "fakedrive2.bin"
    fake.write_bytes(b"")  # lseek SEEK_END akan memberi 0 untuk file kosong
    monkeypatch.setattr(source_mod.sys, "platform", "win32")
    monkeypatch.setattr(source_mod, "_WIN_DEVICE_RE", re.compile(".*"))  # anggap semua path = device
    src = source_mod.RawSource(str(fake), size_hint=123456789)
    assert src.size == 123456789
    assert src.is_device is True
    src.close()
