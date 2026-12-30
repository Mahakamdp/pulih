"""File carving: pindai header, lalu validasi struktur untuk menentukan akhir file."""
from .formats import FOOTERS, SIGNATURES, Ctx
from .reassemble import indirect_view, trim, view_footers
from .source import ExtentSource

CHUNK = 8 * 1024 * 1024
OVERLAP = 32


def scan(r, groups, align=512, progress=None):
    """Lintasan pertama (linear): kumpulkan posisi header dan footer."""
    sigs = [s for s in SIGNATURES if s[0] in groups]
    fpats = [p for g in groups for p in FOOTERS.get(g, [])]
    heads, foots = [], {p: [] for p in fpats}
    by2 = {}
    for s in sigs:
        by2.setdefault((s[2], s[1][:2]), []).append(s)
    poss = sorted({s[2] for s in sigs})
    off = 0
    while off < r.size:
        d = r.read(off, CHUNK + OVERLAP)
        n = min(CHUNK, len(d))
        if align > 1:
            for i in range(-off % align, n, align):
                for pos in poss:
                    for s in by2.get((pos, d[i + pos:i + pos + 2]), ()):
                        if d.startswith(s[1], i + pos):
                            heads.append((off + i, s))
        else:
            for s in sigs:
                # Magic yang posisinya bukan 0 dimulai sebelum tempat ia ditemukan.
                i = d.find(s[1], s[2])
                while 0 <= i and i - s[2] < n:
                    heads.append((off + i - s[2], s))
                    i = d.find(s[1], i + 1)
        for p in fpats:
            i = d.find(p)
            while 0 <= i < n:
                foots[p].append(off + i)
                i = d.find(p, i + 1)
        off += n
        if progress:
            progress(off, r.size)
    heads.sort(key=lambda h: h[0])
    return heads, foots


def carve(r, groups, align=512, max_size=4 << 30, progress=None, rebuild=None):
    """Hasilkan (bagian, Found); bagian = rentang [(awal, akhir)] di r yang membentuk file.

    rebuild(offset, kelompok, footer) dipanggil untuk file yang putus dan boleh mengembalikan hasil sambungan.
    """
    heads, foots = scan(r, groups, align, progress)
    ctx = Ctx(foots, max_size)
    skip_to = 0
    for off, sig in heads:
        if off < skip_to:
            continue  # objek tertanam di dalam file yang sudah pulih utuh
        parts = indirect_view(r, off)
        if parts:
            v = ExtentSource(r, parts)
            f = sig[3](v, 0, Ctx(view_footers(foots, parts), max_size))
            if f and f.confidence != "partial" and f.size > parts[0][1] - off:
                parts = trim(parts, f.size)
                f.note = "; ".join(x for x in (f.note, "blok indirect ext2/3 dilewati") if x)
                if f.confidence != "header":
                    skip_to = parts[-1][1]
                yield parts, f
                continue
        f = sig[3](r, off, ctx)
        if rebuild and (f is None or f.confidence == "partial"):
            got = rebuild(off, sig[0], foots)
            if got:
                yield got
                continue
        if not f or f.size <= 0:
            continue
        if f.confidence == "verified" or (f.confidence == "structural" and sig[0] in ("jpg", "gif", "pdf", "ole", "zip")):
            skip_to = off + f.size
        yield [(off, off + f.size)], f
