"""Subperintah `pulih sandi`: pemulihan password untuk file dan volume MILIK PENGGUNA SENDIRI."""
import getpass
import os
import sys

from . import disk, engine
from .formats import FormatError, detect, ntlm_target, open_file_target

GATE = (
    "Alat ini hanya untuk memulihkan akses ke data MILIK ANDA SENDIRI yang passwordnya lupa.\n"
    "Menggunakannya pada file, akun, atau perangkat milik orang lain tanpa izin adalah melanggar hukum.\n")


def _confirm_owner(a):
    if a.saya_pemilik:
        return True
    if not sys.stdin.isatty():
        print(GATE + "Jalankan ulang dengan --saya-pemilik untuk menegaskan bahwa target ini milik Anda.",
              file=sys.stderr)
        return False
    sys.stderr.write("\n" + GATE + "Ketik 'ya' bila target ini milik Anda dan Anda berhak membukanya: ")
    sys.stderr.flush()
    return sys.stdin.readline().strip().lower() in ("ya", "y", "yes")


def _sources(a):
    extra = []
    if a.coba:
        extra = a.coba
    elif a.passphrase:
        extra = [getpass.getpass("Passphrase: ")]
    if not (a.wordlist or a.mask or extra):
        return None, "Berikan --wordlist, --mask, --coba, atau --passphrase sebagai sumber kandidat."
    if a.wordlist and not os.path.exists(a.wordlist):
        return None, f"Wordlist tidak ditemukan: {a.wordlist}"
    return dict(wordlist=a.wordlist, masks=a.mask or (), rules=a.rules or (), extra=extra), None


def _report(a, label, pw, tried, found_extra=None):
    print()
    if pw is None:
        print(f"Password TIDAK ditemukan untuk {label} setelah {tried} kandidat.", file=sys.stderr)
        print("Coba wordlist lebih besar, tambah --rules leet, atau mask yang lebih luas.", file=sys.stderr)
        return 1
    print(f"DITEMUKAN untuk {label}:")
    print(f"  password: {pw}")
    if found_extra:
        for k, v in found_extra.items():
            print(f"  {k}: {v}")
    if a.output:
        with open(a.output, "a", encoding="utf-8") as f:
            f.write(f"{label}\t{pw}\n")
        print(f"  (dicatat ke {a.output})")
    return 0


def cmd_sandi(a):
    if a.john or a.info:
        return _hashonly(a)
    if not _confirm_owner(a):
        return 2
    src, err = _sources(a)
    if err:
        print(f"Galat: {err}", file=sys.stderr)
        return 2
    rules = a.rules or ()

    # NTLM hash langsung
    if a.ntlm:
        tg = ntlm_target(a.ntlm)
        pw, n = engine.attack(tg.verify, limit=a.limit, **src)
        return _report(a, tg.desc, pw, n)

    if not os.path.exists(a.target):
        print(f"Galat: target tidak ditemukan: {a.target}", file=sys.stderr)
        return 2

    with open(a.target, "rb") as f:
        head = f.read(16)
    is_disk = disk.BL_SIG in head or head[:6] == b"LUKS\xba\xbe" or a.disk or os.path.getsize(a.target) > (64 << 20)

    if is_disk and detect(head) is None:
        return _disk(a, src)

    try:
        tg = open_file_target(a.target)
    except FormatError as e:
        print(f"Galat: {e}", file=sys.stderr)
        return 2
    verify = getattr(tg, "confirm", None) or tg.verify
    pw, n = engine.attack(verify, limit=a.limit, **src)
    return _report(a, tg.desc, pw, n)


def _disk(a, src):
    with open(a.target, "rb") as f:
        data = f.read(1 << 20) if os.path.getsize(a.target) > (4 << 20) else f.read()
    try:
        if disk.BL_SIG in data[:1024]:
            tg = disk.bitlocker_unlock(data)
        elif data[:6] == b"LUKS\xba\xbe":
            tg = disk.luks_unlock(data)
        else:
            tg = disk.veracrypt_unlock(data)
    except FormatError as e:
        print(f"Galat: {e}", file=sys.stderr)
        return 2
    pw, n = engine.attack(tg.verify, limit=a.limit, **src)
    howto = {"luks1": "cryptsetup open --type luks <image> nama",
             "luks2": "cryptsetup open --type luks <image> nama",
             "bitlocker": "dislocker -V <image> -u<password> -- /mnt/bl",
             "veracrypt": "veracrypt --mount <image> (masukkan passphrase)"}.get(tg.fmt, "")
    return _report(a, tg.desc, pw, n, {"buka volume dengan": howto} if pw else None)


def _hashonly(a):
    if a.ntlm:
        print(ntlm_target(a.ntlm).john())
        return 0
    try:
        tg = open_file_target(a.target)
    except FormatError:
        with open(a.target, "rb") as f:
            data = f.read(1 << 20)
        tg = disk.luks_unlock(data) if data[:6] == b"LUKS\xba\xbe" else disk.bitlocker_unlock(data)
    jh = tg.john() if tg.john else None
    if a.info:
        print(f"Format: {tg.desc}")
        print(f"Hash John/Hashcat: {'(tidak tersedia)' if not jh else 'tersedia, pakai --john'}")
        return 0
    if not jh:
        print("Hash format John tidak tersedia untuk format ini.", file=sys.stderr)
        return 1
    print(jh)
    return 0


def add_parser(sub):
    s = sub.add_parser("sandi", help="pulihkan password file/volume MILIK ANDA (ZIP, RAR, PDF, Office, LUKS, BitLocker, VeraCrypt, NTLM)")
    s.add_argument("target", nargs="?", help="file atau image volume milik Anda")
    s.add_argument("--ntlm", metavar="HASH", help="hash NTLM (32 hex atau baris pwdump) alih-alih file")
    g = s.add_argument_group("sumber kandidat")
    g.add_argument("--wordlist", "-w", help="file wordlist (satu kandidat per baris)")
    g.add_argument("--mask", action="append", help="pola mask, mis. rahasia?d?d (?d ?l ?u ?s ?a); bisa diulang")
    g.add_argument("--rules", action="append", choices=["leet"], help="mutasi: akhiran angka/tahun/simbol + kapital, 'leet' untuk substitusi")
    g.add_argument("--coba", action="append", metavar="PW", help="coba password tertentu langsung; bisa diulang")
    g.add_argument("--passphrase", action="store_true", help="minta passphrase lewat prompt (untuk volume disk)")
    s.add_argument("--limit", type=int, help="berhenti setelah N kandidat")
    s.add_argument("--disk", action="store_true", help="paksa perlakukan target sebagai volume terenkripsi")
    s.add_argument("--output", "-o", help="catat password yang ditemukan ke file")
    s.add_argument("--john", action="store_true", help="cetak hash format John/Hashcat lalu keluar (untuk cracking GPU)")
    s.add_argument("--info", action="store_true", help="tampilkan format dan ketersediaan hash lalu keluar")
    s.add_argument("--saya-pemilik", dest="saya_pemilik", action="store_true",
                   help="tegaskan target ini milik Anda dan Anda berhak membukanya (lewati konfirmasi)")
    s.set_defaults(fn=cmd_sandi, rules_default=())
    return s
