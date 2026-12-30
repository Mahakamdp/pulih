"""Uji buta: susun image berisi file utuh, terpecah, dan tertimpa, lalu ukur hasil Pulih.

Ukuran terpenting: tidak boleh ada file berlabel "teruji" yang isinya berbeda dari aslinya.
Pakai: python bench/bench.py [seed] [jumlah file]
"""
import hashlib
import io
import json
import random
import sys
import tempfile
import zipfile
from pathlib import Path

from PIL import Image, ImageFilter

from pulih.cli import main

CL = 4096


def photo(rnd, w, h):
    small = Image.frombytes("RGB", (w // 8, h // 8), rnd.randbytes(w // 8 * (h // 8) * 3))
    im = small.resize((w, h), Image.BICUBIC).filter(ImageFilter.GaussianBlur(1))
    return Image.blend(im, Image.frombytes("RGB", (w, h), rnd.randbytes(w * h * 3)), 0.08)


def make(rnd, kind):
    b = io.BytesIO()
    if kind == "jpg":
        photo(rnd, rnd.randrange(400, 1600), rnd.randrange(400, 1200)).save(
            b, "JPEG", quality=rnd.choice([75, 88, 95]), progressive=rnd.random() < .2)
    elif kind == "png":
        photo(rnd, rnd.randrange(100, 400), rnd.randrange(100, 400)).save(b, "PNG")
    else:
        with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", "<Types/>" * 30)
            z.writestr("word/document.xml", " ".join(str(rnd.random()) for _ in range(rnd.randrange(500, 20000))))
            for i in range(rnd.randrange(3)):
                z.writestr(f"word/media/image{i}.png", make(rnd, "png"))
    return b.getvalue()


def filler(rnd, n, pool):
    k = rnd.randrange(4)
    if k == 0:
        return rnd.randbytes(n)
    if k == 1:
        return bytes(n)
    if k == 2:
        return (b"log %d: teks biasa untuk mengisi celah\n" % rnd.randrange(10**6) * (n // 20 + 1))[:n]
    d = rnd.choice(pool)  # potongan tengah file lain yang sejenis: celah tersulit
    d = d[CL * (len(d) // CL // 2):]
    return (d + rnd.randbytes(n))[:n]


def run(seed, count):
    rnd = random.Random(seed)
    pad = lambda d: d + bytes(-len(d) % CL)
    pool = [make(rnd, k) for k in ("jpg", "png", "docx", "jpg")]
    img, truth = bytearray(rnd.randbytes(CL)), {}
    for i in range(count):
        kind, mode = rnd.choice(["jpg", "png", "docx"]), rnd.choice(["utuh", "terpecah", "tertimpa"])
        d = make(rnd, kind)
        truth[hashlib.sha256(d).hexdigest()] = (kind, mode, len(d))
        n = len(pad(d)) // CL
        d2 = bytearray(pad(d))
        if mode != "utuh" and n < 3:
            mode = "utuh"
            truth[hashlib.sha256(d).hexdigest()] = (kind, mode, len(d))
        if mode == "terpecah":
            c = rnd.randrange(1, n) * CL
            d2[c:c] = filler(rnd, rnd.randrange(1, 200) * CL, pool)
        elif mode == "tertimpa":
            c, k = rnd.randrange(1, n - 1), rnd.randrange(1, 4)
            k = min(k, n - 1 - c)
            d2[c * CL:(c + k) * CL] = filler(rnd, k * CL, pool)
        img += d2
        img += filler(rnd, rnd.randrange(3) * CL, pool)
    with tempfile.TemporaryDirectory() as t:
        p = Path(t, "bench.dd")
        p.write_bytes(img)
        main(["carve", str(p), "-o", f"{t}/o", "--no-source-hash"])
        res = json.loads(Path(t, "o", "report.json").read_text())["hasil"]
    got = {r["sha256"]: r["tingkat"] for r in res if r["tingkat"] != "duplikat"}
    # File PNG di dalam docx yang rusak sah ditemukan sendiri, tetapi bukan bagian kunci jawaban.
    wrong = [r for r in res if r["tingkat"] == "teruji" and r["sha256"] not in truth]
    out = {}
    for h, (kind, mode, _) in truth.items():
        a = out.setdefault((mode, kind), [0, 0, 0])
        a[1] += 1
        a[2] += h in got
        a[0] += got.get(h) == "teruji"
    joined = [r["sha256"] in truth for r in res if r["status"] == "joined"]
    return out, wrong, joined


if __name__ == "__main__":
    seed, count = int(sys.argv[1]) if len(sys.argv) > 1 else 1, int(sys.argv[2]) if len(sys.argv) > 2 else 40
    out, wrong, joined = run(seed, count)
    for (mode, kind), (a, n, any_) in sorted(out.items()):
        print(f"HASIL {mode:<9} {kind:<5} teruji {a} identik {any_} dari {n}")
    print(f"HASIL sambungan-jpg benar {sum(joined)} dari {len(joined)}")
    print(f"HASIL salah-label {len(wrong)}", [(r["jenis"], r["ukuran"], r["catatan"][:80]) for r in wrong[:5]])
