"""Folder kasus: penulisan hasil, hash, manifest, dan log audit."""
import csv
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

from .check import grade

FIELDS = ["id", "metode", "file", "ukuran", "sha256", "md5", "tingkat", "keutuhan_persen", "bukti", "status", "jenis", "path_asli", "inode", "volume",
          "offset_sumber", "jumlah_fragmen", "mtime_utc", "atime_utc", "ctime_utc", "crtime_utc", "duplikat_dari",
          "catatan"]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def iso(t):
    try:
        return datetime.fromtimestamp(t, timezone.utc).isoformat() if t else ""
    except (OverflowError, ValueError, OSError):
        return ""


def safe_name(s, limit=120):
    """Nama dari media bukti tidak dipercaya: buang pemisah path, karakter kontrol, nama khusus Windows."""
    s = re.sub(r'[\x00-\x1f\x7f<>:"/\\|?*\u202a-\u202e\u2066-\u2069]', "_", s)
    s = s.encode("utf-8", "replace").decode("utf-8").rstrip(". ")
    if not s.strip("._ "):
        s = "_" + s.replace(".", "_")
    if re.match(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\.|$)", s):
        s = "_" + s
    if len(s.encode()) > limit:
        stem, dot, ext = s.rpartition(".")
        ext = dot + ext if dot and len(ext) <= 10 else ""
        s = s.encode()[: limit - len(ext.encode())].decode("utf-8", "ignore") + ext
    return s


FOLDER = {"teruji": "1_teruji", "belum_teruji": "2_belum_teruji", "rusak": "3_rusak"}


class Case:
    def __init__(self, out, meta, checker):
        self.checker = checker
        self.out = os.path.abspath(out)
        if os.path.exists(self.out) and (not os.path.isdir(self.out) or os.listdir(self.out)):
            raise FileExistsError(f"Folder hasil {self.out} sudah ada dan tidak kosong; pakai folder baru")
        os.makedirs(self.out, exist_ok=True)
        self.meta = {"mulai_utc": now(), **meta}
        self.items = []
        self.seen = {}
        self._log = open(os.path.join(self.out, "audit.log"), "x", encoding="utf-8")

    def log(self, msg, echo=False):
        if not self._log.closed:
            self._log.write(f"{now()} {msg}\n".encode("utf-8", "replace").decode())
            self._log.flush()
        if echo:
            print(msg, file=sys.stderr)

    def save(self, rel, chunks, group=None, intact=100.0, damaged="", keep_dup=True, **info):
        """Tulis satu hasil, uji isinya, lalu tempatkan di folder sesuai tingkat keutuhannya.

        rel sudah harus aman. damaged berisi alasan bila kerusakan sudah diketahui sebelum diuji.
        """
        path = os.path.join(self.out, "sementara.tmp")
        sha, md5, n, err = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0, ""
        with open(path, "xb") as f:
            try:
                for c in chunks:
                    f.write(c)
                    sha.update(c)
                    md5.update(c)
                    n += len(c)
            except OSError as e:
                if e.errno is not None:  # mis. disk tujuan penuh: hentikan proses
                    f.close()
                    os.unlink(path)
                    raise
                err = str(e)
        if err:
            info["status"] = "sebagian"
            info["catatan"] = "; ".join(x for x in (info.get("catatan"), err) if x)
        h = sha.hexdigest()
        dup = self.seen.get(h, "")
        if dup and not keep_dup:
            os.unlink(path)
            first = self.items[dup - 1]
            return self.record(ukuran=n, sha256=h, md5=md5.hexdigest(), duplikat_dari=dup, tingkat="duplikat",
                               keutuhan_persen=first["keutuhan_persen"], bukti=first["bukti"], **info)
        persen, proof, note = self.checker(path, group)
        level = grade(persen, proof, note)
        if damaged or err:
            level, note = "rusak", "; ".join(x for x in (damaged, note) if x)
            persen = intact if intact < 100 else persen if persen is not None and persen < 100 else None
        if level == "teruji" and info["status"] == "joined":
            level = "belum_teruji"  # decoder sudah dipakai untuk memilih sambungan, jadi bukan bukti yang berdiri sendiri
        info["catatan"] = "; ".join(x for x in (info.get("catatan"), note) if x)
        rel = [FOLDER[level], *rel]
        base, k = rel[-1], 1
        while os.path.lexists(os.path.join(self.out, *rel)):
            rel[-1] = f"{k}_{base}"
            k += 1
        final = os.path.join(self.out, *rel)
        os.makedirs(os.path.dirname(final), exist_ok=True)
        os.rename(path, final)
        rec = self.record(file="/".join(rel), ukuran=n, sha256=h, md5=md5.hexdigest(), duplikat_dari=dup,
                          tingkat=level, keutuhan_persen="" if persen is None else persen, bukti=proof, **info)
        self.seen.setdefault(h, rec["id"])
        return rec

    def record(self, **info):
        rec = {k: "" for k in FIELDS}
        rec.update(info, id=len(self.items) + 1)
        self.items.append(rec)
        return rec

    def finish(self):
        self.meta["selesai_utc"] = now()
        with open(os.path.join(self.out, "manifest.csv"), "w", newline="", encoding="utf-8-sig", errors="replace") as f:
            w = csv.DictWriter(f, FIELDS, extrasaction="ignore")
            w.writeheader()
            for r in self.items:
                # Cegah nama file dari bukti dijalankan sebagai rumus oleh Excel.
                w.writerow({k: "'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" and v else v
                            for k, v in r.items()})
        with open(os.path.join(self.out, "report.json"), "w", encoding="utf-8", errors="replace") as f:
            json.dump({"kasus": self.meta, "hasil": self.items}, f, ensure_ascii=False, indent=1)
        hs = []
        for n in ("manifest.csv", "report.json"):
            with open(os.path.join(self.out, n), "rb") as f:
                hs.append(f"SHA-256 {n}: {hashlib.file_digest(f, 'sha256').hexdigest()}")
        for h in hs:
            self.log(h)
        self.log("SELESAI")
        self._log.close()


def verify(out):
    """Hitung ulang hash semua hasil. Mengembalikan (jumlah diperiksa, daftar masalah)."""
    with open(os.path.join(out, "report.json"), encoding="utf-8") as f:
        items = [r for r in json.load(f)["hasil"] if r["file"]]
    bad = []
    for r in items:
        p = os.path.join(out, *r["file"].split("/"))
        try:
            with open(p, "rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != r["sha256"]:
                    bad.append(f"BERUBAH {r['file']}")
        except OSError:
            bad.append(f"HILANG {r['file']}")
    return len(items), bad
