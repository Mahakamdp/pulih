"""Pulih Desktop: antarmuka grafis untuk pulih, dijalankan lewat pywebview.

Backend (kelas Api) memanggil langsung modul pulih (bukan subprocess), mengirim progres ke frontend
lewat window.pywebview.api / evaluate_js. Frontend adalah satu halaman HTML statis (assets/index.html).
"""
import json
import os
import sys
import threading
import traceback
import webbrowser

import webview

if not getattr(sys, "frozen", False):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pulih import __version__, devices, fs, journal, report
from pulih.carve import carve
from pulih.case import Case, safe_name
from pulih.check import Checker
from pulih.cli import EXT_GROUP, GROUPS, device_warnings, run_carve, run_undelete, size_arg
from pulih.reassemble import rebuild as reassemble_rebuild
from pulih.sandi import disk as sandi_disk
from pulih.sandi import engine as sandi_engine
from pulih.sandi.formats import FormatError, detect as sandi_detect, ntlm_target, open_file_target

if getattr(sys, "frozen", False):
    # PyInstaller flattens the entry script to the bundle root, so __file__
    # no longer reflects the source tree's gui/ subfolder. Bundled data
    # (added as "gui/assets" in pulih.spec) lives under sys._MEIPASS/gui instead.
    APP_DIR = os.path.join(sys._MEIPASS, "gui")
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))


class Api:
    def __init__(self):
        self.window = None
        self._cancel = threading.Event()
        self._busy = False

    def _emit(self, event, data):
        if self.window:
            payload = json.dumps(data)
            self.window.evaluate_js(f"window.pulihEvent({json.dumps(event)}, {payload})")

    # --- dialog file/folder ---

    def pick_file(self, title="Pilih berkas"):
        r = self.window.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=False)
        return r[0] if r else None

    def pick_folder(self, title="Pilih folder"):
        r = self.window.create_file_dialog(webview.FOLDER_DIALOG)
        return r[0] if r else None

    def pick_save_folder(self, title="Folder hasil (baru)"):
        r = self.window.create_file_dialog(webview.FOLDER_DIALOG)
        return r[0] if r else None

    def open_path(self, path):
        try:
            webbrowser.open("file://" + os.path.abspath(path))
            return True
        except Exception:
            return False

    def reveal_folder(self, path):
        folder = path if os.path.isdir(path) else os.path.dirname(path)
        try:
            if sys.platform == "win32":
                os.startfile(folder)  # noqa
            else:
                webbrowser.open("file://" + os.path.abspath(folder))
            return True
        except Exception:
            return False

    def version(self):
        return __version__

    def list_devices(self):
        return devices.list_devices()

    def cancel(self):
        self._cancel.set()
        return True

    # --- Recovery data ---

    def start_recover(self, opts):
        if self._busy:
            return {"ok": False, "error": "Proses lain sedang berjalan."}
        self._busy = True
        self._cancel.clear()
        threading.Thread(target=self._run_recover, args=(opts,), daemon=True).start()
        return {"ok": True}

    def _run_recover(self, opts):
        try:
            self._do_recover(opts)
        except Exception as e:
            self._emit("error", {"message": f"{type(e).__name__}: {e}", "trace": traceback.format_exc()})
        finally:
            self._busy = False
            self._emit("done", {})

    def _do_recover(self, opts):
        from pulih.source import SourceError, hash_source, open_source

        source, output = opts["source"], opts["output"]
        modes = opts.get("modes", ["undelete", "carve"])
        types = opts.get("types") or GROUPS
        scope = opts.get("scope", "unalloc")
        align = int(opts.get("align", 512))
        max_size = size_arg(str(opts.get("max_size", "4G")))
        no_hash = bool(opts.get("no_source_hash"))

        self._emit("log", {"text": f"Membuka sumber: {source}"})
        src = open_source(source, lambda m, *_: self._emit("log", {"text": m}),
                           size_hint=opts.get("device_size_hint"))

        class _A:
            pass
        a = _A()
        a.case, a.evidence, a.examiner = opts.get("case", ""), opts.get("evidence", ""), opts.get("examiner", "")
        a.types, a.scope, a.align, a.max_size = types, scope, align, max_size
        a.no_join = bool(opts.get("no_join"))
        a.deep = bool(opts.get("deep"))
        a.cluster = opts.get("cluster")

        import platform
        case = Case(output, {
            "alat": f"pulih {__version__} (GUI)", "python": platform.python_version(),
            "sistem": platform.platform(), "pytsk3": fs.pytsk3.TSK_VERSION_STR if fs.pytsk3 else None,
            "perintah": ["gui", source], "nomor_kasus": a.case, "nomor_bukti": a.evidence,
            "pemeriksa": a.examiner, "sumber": os.path.abspath(source), "jenis_sumber": src.kind,
            "ukuran_sumber": src.size,
        }, Checker())
        src.log = case.log
        self._emit("stage", {"stage": "buka", "label": "Membuka sumber"})

        def progress(done, total):
            if self._cancel.is_set():
                raise KeyboardInterrupt("dibatalkan")
            self._emit("progress", {"done": done, "total": total})

        try:
            before = None
            if not no_hash:
                self._emit("stage", {"stage": "hash", "label": "Menghitung hash sumber"})
                before = hash_source(src, progress)
                case.meta["hash_sumber_awal"] = before
                for k, h in before.items():
                    case.log(f"Hash sumber {k}: {h}")
                self._emit("hash", before)

            self._emit("stage", {"stage": "fs", "label": "Membaca filesystem"})
            device_warnings(src, case.log)
            vols = fs.volumes(src)
            case.meta["volume"] = [{"indeks": v.index, "offset": v.offset, "ukuran": v.size, "jenis": v.fstype,
                                    "enkripsi": v.encrypted, "catatan": v.note} for v in vols]
            for v in vols:
                kind = f"TERENKRIPSI ({v.encrypted})" if v.encrypted else v.fstype or "tidak dikenal"
                self._emit("log", {"text": f"Volume {v.index}: {kind}, offset {v.offset}"})

            if "undelete" in modes:
                self._emit("stage", {"stage": "undelete", "label": "Memulihkan file terhapus (metadata)"})
                run_undelete(case, src, vols, a)
                self._emit("tally", self._tally(case))
            if "carve" in modes:
                self._emit("stage", {"stage": "carve", "label": "Memindai dan carving"})
                run_carve(case, src, vols, a, progress=progress)
                self._emit("tally", self._tally(case))

            if before:
                self._emit("stage", {"stage": "verif", "label": "Memverifikasi sumber tidak berubah"})
                same = hash_source(src, progress) == before
                case.meta["sumber_tidak_berubah"] = same
                case.log("Hash sumber sesudah proses " + ("SAMA" if same else "BERBEDA"), True)
        finally:
            case.meta["sektor_rusak"] = src.bad
            case.finish()
            rp = None
            try:
                rp = report.build(case.out, thumbs=not opts.get("no_thumbnails"))
            except Exception as e:
                case.log(f"Laporan HTML gagal: {e}", True)
            src.close()
        self._emit("finished", {"output": case.out, "report": rp, "tally": self._tally(case)})

    def _tally(self, case):
        from collections import Counter
        c = Counter(r["tingkat"] or "metadata" for r in case.items)
        return dict(c)

    # --- Pemulihan password ---

    def inspect_sandi(self, path, ntlm):
        try:
            if ntlm:
                tg = ntlm_target(ntlm)
            else:
                tg = open_file_target(path)
            return {"ok": True, "desc": tg.desc, "fmt": tg.fmt, "has_john": bool(tg.john and tg.john())}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def start_sandi(self, opts):
        if self._busy:
            return {"ok": False, "error": "Proses lain sedang berjalan."}
        if not opts.get("owner_confirmed"):
            return {"ok": False, "error": "Harap konfirmasi bahwa target ini milik Anda sendiri."}
        self._busy = True
        self._cancel.clear()
        threading.Thread(target=self._run_sandi, args=(opts,), daemon=True).start()
        return {"ok": True}

    def _run_sandi(self, opts):
        try:
            self._do_sandi(opts)
        except Exception as e:
            self._emit("error", {"message": f"{type(e).__name__}: {e}", "trace": traceback.format_exc()})
        finally:
            self._busy = False
            self._emit("done", {})

    def _do_sandi(self, opts):
        path, ntlm = opts.get("path"), opts.get("ntlm")
        wordlist, masks = opts.get("wordlist"), [m for m in (opts.get("masks") or []) if m]
        rules = ["leet"] if opts.get("leet") else []
        extra = [p for p in (opts.get("tries") or []) if p]
        limit = opts.get("limit")

        if ntlm:
            tg = ntlm_target(ntlm)
            verify = tg.verify
        else:
            data_head = open(path, "rb").read(16)
            is_disk = sandi_disk.BL_SIG in open(path, "rb").read(65600) or data_head[:6] == b"LUKS\xba\xbe" \
                or (sandi_detect(data_head) is None and os.path.getsize(path) > (64 << 20))
            if is_disk:
                raw = open(path, "rb").read(min(os.path.getsize(path), 1 << 20))
                if sandi_disk.BL_SIG in raw[:1024]:
                    tg = sandi_disk.bitlocker_unlock(raw)
                elif raw[:6] == b"LUKS\xba\xbe":
                    tg = sandi_disk.luks_unlock(raw)
                else:
                    tg = sandi_disk.veracrypt_unlock(raw)
            else:
                tg = open_file_target(path)
            verify = getattr(tg, "confirm", None) or tg.verify

        self._emit("sandi_target", {"desc": tg.desc})
        total = sandi_engine.total(wordlist, masks, rules, extra)
        self._emit("sandi_total", {"total": total})

        n = 0
        found = None
        import time
        t0 = last = time.monotonic()
        for pw in sandi_engine.candidates(wordlist, masks, rules, extra):
            if self._cancel.is_set():
                break
            if limit and n >= limit:
                break
            n += 1
            if verify(pw):
                found = pw
                break
            t = time.monotonic()
            if t - last > 0.4:
                last = t
                self._emit("sandi_progress", {"n": n, "total": total, "rate": n / max(t - t0, 1e-6)})
        self._emit("sandi_result", {"found": found, "tried": n, "desc": tg.desc})


def _fatal(message):
    # console=False di build Windows berarti tidak ada jendela konsol yang
    # menampilkan traceback - tanpa ini, galat saat startup (mis. WebView2
    # Runtime belum terpasang) akan terlihat seperti aplikasi diam-diam gagal
    # tanpa pesan apa pun. Tulis juga ke log file supaya bisa dilacak.
    try:
        log_dir = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "Pulih")
        os.makedirs(log_dir, exist_ok=True)
        with open(os.path.join(log_dir, "crash.log"), "a", encoding="utf-8") as f:
            f.write(message + "\n\n")
    except Exception:
        pass
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, message, "Pulih gagal dijalankan", 0x10)  # MB_ICONERROR
    else:
        print(message, file=sys.stderr)


def main():
    try:
        api = Api()
        window = webview.create_window(
            "Pulih — Recovery Data & Password", url=os.path.join(APP_DIR, "assets", "index.html"),
            js_api=api, width=1180, height=760, min_size=(900, 600), background_color="#F5F3FB")
        api.window = window
        webview.start(debug=os.environ.get("PULIH_DEBUG") == "1")
    except Exception:
        _fatal(
            "Pulih tidak bisa menampilkan jendelanya.\n\n"
            "Penyebab tersering: Microsoft Edge WebView2 Runtime belum terpasang "
            "di komputer ini. Unduh gratis dari Microsoft:\n"
            "https://developer.microsoft.com/microsoft-edge/webview2/\n\n"
            "Rincian teknis:\n" + traceback.format_exc()
        )
        raise


if __name__ == "__main__":
    main()
