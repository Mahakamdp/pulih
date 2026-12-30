import hashlib
import os
import shutil
import subprocess

import pytest

from pulih.sandi import engine, formats
from Crypto.Hash import MD4 as _MD4mod
from pulih.sandi.formats import ntlm_target, open_file_target, zip_target

_md4 = _MD4mod.new

need = lambda *t: pytest.mark.skipif(not all(map(shutil.which, t)), reason=f"butuh {t}")
SECRET = b"rahasia-dokumen-penting ini isi yang dilindungi password\n" * 3


def write(tmp, data, name):
    p = tmp / name
    p.write_bytes(data)
    return str(p)


def plain(tmp):
    return write(tmp, SECRET, "secret.txt")


# --- engine ---

def test_mask_enumeration():
    assert engine.mask_count("?d?d") == 100
    vals = list(engine.from_mask("a?d"))
    assert vals[:3] == ["a0", "a1", "a2"] and len(vals) == 10


def test_mutate_suffix_and_leet():
    out = set(engine.mutate("halo", ["leet"]))
    assert "halo" in out and "Halo123" in out and "h4lo" in out


def test_attack_finds_and_counts():
    hit = {"x": 0}

    def verify(pw):
        return pw == "zzz"
    pw, n = engine.attack(verify, masks=["?l?l?l"], progress=False)
    assert pw == "zzz"


def test_attack_limit():
    pw, n = engine.attack(lambda p: False, masks=["?d?d?d?d"], limit=50, progress=False)
    assert pw is None and n == 50


# --- NTLM (murni, tanpa alat luar) ---

def test_ntlm_roundtrip():
    h = _md4("Rahasia1!".encode("utf-16-le")).hexdigest()
    tg = ntlm_target(h)
    assert tg.verify("Rahasia1!") and not tg.verify("salah")
    assert tg.john() == h


def test_ntlm_pwdump_line():
    h = _md4("abc".encode("utf-16-le")).hexdigest()
    tg = ntlm_target(f"budi:1001:{'0'*32}:{h}:::")
    assert "budi" in tg.desc and tg.verify("abc")


def test_ntlm_bad_input():
    with pytest.raises(formats.FormatError):
        ntlm_target("bukan-hash")


# --- ZIP ---

@need("zip")
def test_zipcrypto(tmp_path):
    z = str(tmp_path / "a.zip")
    subprocess.run(["zip", "-j", "--password", "terbuka123", z, plain(tmp_path)], check=True, capture_output=True)
    tg = zip_target(open(z, "rb").read())
    assert tg.fmt == "zipcrypto"
    assert tg.confirm("terbuka123") and not tg.confirm("salah")
    pw, _ = engine.attack(tg.confirm, extra=["salah", "terbuka123"], progress=False)
    assert pw == "terbuka123"


@need("7z")
def test_zip_aes(tmp_path):
    z = str(tmp_path / "a.zip")
    subprocess.run(["7z", "a", "-tzip", "-ptembus99", "-mem=AES256", z, plain(tmp_path)], check=True, capture_output=True)
    tg = zip_target(open(z, "rb").read())
    assert "AES" in tg.desc
    assert tg.confirm("tembus99") and not tg.verify("salah")
    assert tg.john().startswith("$zip2$")


# --- PDF (pikepdf) ---

@pytest.mark.parametrize("R,aes,meta", [(2, False, False), (4, False, False), (4, True, True), (6, True, True)])
def test_pdf(tmp_path, R, aes, meta):
    pikepdf = pytest.importorskip("pikepdf")
    p = str(tmp_path / "e.pdf")
    doc = pikepdf.new()
    doc.add_blank_page(page_size=(200, 200))
    doc.save(p, encryption=pikepdf.Encryption(user="bukapdf7", owner="own", R=R, aes=aes, metadata=meta))
    tg = open_file_target(p)
    assert tg.verify("bukapdf7") and not tg.verify("salah")
    assert tg.john().startswith("$pdf$")


# --- RAR5 ---

@need("rar")
def test_rar5(tmp_path):
    r = str(tmp_path / "a.rar")
    subprocess.run(["rar", "a", "-hpbukarar6", "-ma5", r, plain(tmp_path)], check=True, capture_output=True, cwd=tmp_path)
    tg = open_file_target(r)
    assert tg.fmt == "rar5"
    assert tg.verify("bukarar6") and not tg.verify("salah")


# --- LUKS ---

@need("cryptsetup")
@pytest.mark.parametrize("ver,args", [("luks1", ["--pbkdf-force-iterations", "1000"]),
                                      ("luks2", ["--pbkdf", "argon2id", "--pbkdf-memory", "32768", "--iter-time", "200"])])
def test_luks(tmp_path, ver, args):
    from pulih.sandi import disk
    img = str(tmp_path / f"{ver}.img")
    with open(img, "wb") as f:
        f.truncate(20 << 20)
    r = subprocess.run(["cryptsetup", "luksFormat", "--type", ver, *args, img, "-"],
                       input=b"bukadisk8", capture_output=True)
    if r.returncode:
        pytest.skip("cryptsetup tidak dapat memformat di sini")
    tg = disk.luks_unlock(open(img, "rb").read())
    assert tg.verify("bukadisk8") and not tg.verify("salah")


# --- gerbang kepemilikan ---

def test_owner_gate_blocks_without_flag(tmp_path, monkeypatch, capsys):
    from pulih.cli import main
    z = plain(tmp_path)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    rc = main(["sandi", z, "--coba", "x"])
    assert rc == 2 and "MILIK ANDA SENDIRI" in capsys.readouterr().err


def test_john_only_no_gate(tmp_path, capsys):
    from pulih.cli import main
    h = _md4("x".encode("utf-16-le")).hexdigest()
    assert main(["sandi", "--ntlm", h, "--john"]) == 0
    assert h in capsys.readouterr().out
