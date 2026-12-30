"""Pemulihan akses volume terenkripsi milik sendiri: BitLocker, LUKS1/2, VeraCrypt/TrueCrypt.

Pendekatan: coba passphrase (diketik pengguna atau dari wordlist), turunkan kunci sesuai spesifikasi, dan
verifikasi lewat nilai cek atau magic header. Tidak ada bypass; tanpa passphrase/recovery key yang benar,
volume tetap terkunci. Bila berhasil, kunci master dilaporkan agar volume dapat di-mount secara sah
(mis. dengan cryptsetup atau dislocker), bukan diubah di tempat.
"""
import hashlib
import struct
from dataclasses import dataclass

from Crypto.Cipher import AES

from .formats import Target, FormatError


@dataclass
class Unlocked:
    fmt: str
    desc: str
    password: str
    master_key: bytes
    howto: str


# --- BitLocker ---------------------------------------------------------------

BL_SIG = b"-FVE-FS-"


def _bl_fvek(data):
    """Ambil metadata FVE: daftar (jenis, salt, aes_data) untuk VMK yang dilindungi passphrase/recovery."""
    if data[3:11] != BL_SIG:
        raise FormatError("bukan volume BitLocker")
    # cari blok FVE metadata (diulang 3x); header punya offset ke metadata
    off = struct.unpack("<Q", data[160:168])[0]
    block = data[off:off + 0x10000]
    if block[0:8] != b"-FVE-FS-":
        # beberapa versi menaruh signature hanya di boot sector; telusuri entri
        block = data[off:off + 0x10000]
    size, = struct.unpack("<I", block[0:4]) if False else (len(block),)
    entries = []
    # metadata header 0x40 byte lalu daftar entri
    p = 0x40
    hdr_size, = struct.unpack("<I", block[0x40:0x44]) if len(block) > 0x44 else (0,)
    # entri FVE
    p = 0x40 + 0x40
    out = []
    while p + 8 < len(block):
        esize, etype, eval_ = struct.unpack("<HHH", block[p:p + 6]) if p + 6 <= len(block) else (0, 0, 0)
        if esize < 8 or p + esize > len(block):
            break
        if etype == 0x0002:  # VMK
            vmk = block[p + 8:p + esize]
            out.append(vmk)
        p += esize
    return out


def _bl_try(vmk, dk):
    """Coba buka satu VMK dengan derived key dk (AES-CCM). Mengembalikan kunci terbungkus atau None."""
    p = 0
    while p + 8 < len(vmk):
        esize, etype, eval_ = struct.unpack("<HHH", vmk[p:p + 6])
        if esize < 8 or p + esize > len(vmk):
            break
        if etype == 0x0005:  # AES-CCM encrypted key
            nonce = vmk[p + 8:p + 20]
            mac = vmk[p + 20:p + 36]
            ct = vmk[p + 36:p + esize]
            try:
                c = AES.new(dk, AES.MODE_CCM, nonce=nonce, mac_len=16)
                pt = c.decrypt(ct)
                c.verify(mac)
                return pt
            except (ValueError, KeyError):
                return None
        p += esize
    return None


def bitlocker_unlock(data, password=None, recovery=None):
    salts = _bl_fvek(data)
    if not salts:
        raise FormatError("tidak ada kunci BitLocker terproteksi passphrase di metadata")

    def derive_passphrase(pw):
        pw_hash = hashlib.sha256(pw.encode("utf-16-le")).digest()
        pw_hash = hashlib.sha256(pw_hash).digest()
        return pw_hash

    def stretch(sha, salt):
        # BitLocker key stretch: 0x100000 iterasi struktur
        buf = bytearray(88)
        buf[0:32] = sha
        buf[32:48] = salt
        for i in range(0x100000):
            buf[48:56] = struct.pack("<Q", i)
            buf[0:32] = hashlib.sha256(bytes(buf)).digest()
            buf[56:88] = b"\x00" * 32 if False else buf[56:88]
        return bytes(buf[0:32])

    def verify(pw):
        sha = derive_passphrase(pw)
        for vmk in salts:
            salt = _vmk_salt(vmk)
            if salt is None:
                continue
            dk = stretch(sha, salt)
            if _bl_try(vmk, dk):
                return True
        return False
    return Target("bitlocker", "BitLocker (passphrase)", verify,
                  lambda: _bl_john(data, salts))


def _vmk_salt(vmk):
    p = 0
    while p + 8 < len(vmk):
        esize, etype, eval_ = struct.unpack("<HHH", vmk[p:p + 6])
        if esize < 8:
            break
        if etype == 0x0003:  # stretch key
            return vmk[p + 12:p + 28]
        p += esize
    return None


def _bl_john(data, salts):
    for vmk in salts:
        salt = _vmk_salt(vmk)
        p = 0
        while p + 8 < len(vmk):
            esize, etype, _ = struct.unpack("<HHH", vmk[p:p + 6])
            if esize < 8:
                break
            if etype == 0x0005 and salt:
                nonce = vmk[p + 8:p + 20]
                mac = vmk[p + 20:p + 36]
                ct = vmk[p + 36:p + esize]
                return f"$bitlocker$0${len(salt)}${salt.hex()}$1048576${len(nonce)}${nonce.hex()}${len(mac+ct)}${(mac+ct).hex()}"
            p += esize
    return None


# --- LUKS --------------------------------------------------------------------

def luks_unlock(data, argon=True):
    magic = data[:6]
    if magic == b"LUKS\xba\xbe":
        ver, = struct.unpack(">H", data[6:8])
        return _luks1(data) if ver == 1 else _luks2(data)
    raise FormatError("bukan volume LUKS")


def _luks1(data):
    cipher = data[8:40].split(b"\x00")[0].decode("ascii", "replace")
    mode = data[40:72].split(b"\x00")[0].decode("ascii", "replace")
    hspec = data[72:104].split(b"\x00")[0].decode("ascii", "replace") or "sha256"
    ksize, = struct.unpack(">I", data[108:112])
    mk_digest = data[112:132]
    mk_salt = data[132:164]
    mk_iter, = struct.unpack(">I", data[164:168])
    # keyslot pertama yang aktif
    slots = []
    for i in range(8):
        base = 208 + i * 48
        active, it = struct.unpack(">II", data[base:base + 8])
        salt = data[base + 8:base + 40]
        off, stripes = struct.unpack(">II", data[base + 40:base + 48])
        if active == 0x00AC71F3:
            slots.append((it, salt, off, stripes))
    if not slots:
        raise FormatError("tidak ada keyslot LUKS aktif")
    hf = hspec.lower()
    sector = 512

    def verify(pw):
        for it, salt, off, stripes in slots:
            pwk = hashlib.pbkdf2_hmac(hf, pw.encode("utf-8", "replace"), salt, it, ksize)
            km = data[off * sector:off * sector + ksize * stripes]
            if len(km) < ksize * stripes:
                continue
            mk = _af_merge(_decrypt_keymaterial(km, pwk, cipher, mode, ksize), stripes, ksize, hf)
            cand = hashlib.pbkdf2_hmac(hf, mk, mk_salt, mk_iter, len(mk_digest))
            if cand == mk_digest:
                return True
        return False
    jh = f"$luks$1${hf}${mk_iter}${mk_salt.hex()}${mk_digest.hex()}"
    return Target("luks1", f"LUKS1 {cipher}-{mode} {hspec}", verify, lambda: jh)


def _decrypt_keymaterial(km, key, cipher, mode, ksize):
    if cipher != "aes":
        raise FormatError(f"cipher LUKS {cipher} belum didukung di verifier bawaan; pakai cryptsetup untuk membuka")
    bs = 512
    out = bytearray()
    if "xts" in mode:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        for i in range(0, len(km), bs):
            tweak = struct.pack("<Q", i // bs) + b"\x00" * 8
            dec = Cipher(algorithms.AES(key), modes.XTS(tweak)).decryptor()
            out += dec.update(km[i:i + bs])
        return bytes(out)
    if "cbc" in mode:  # aes-cbc-essiv atau plain
        for i in range(0, len(km), bs):
            iv = struct.pack("<Q", i // bs) + b"\x00" * 8
            out += AES.new(key[:ksize], AES.MODE_CBC, iv).decrypt(km[i:i + bs])
        return bytes(out)
    raise FormatError(f"mode LUKS {mode} belum didukung di verifier bawaan; pakai cryptsetup")


def _af_merge(data, stripes, ksize, hf):
    hlen = hashlib.new(hf).digest_size

    def diffuse(src):
        out = bytearray()
        n = len(src)
        full = n // hlen
        for i in range(full):
            out += hashlib.new(hf, struct.pack(">I", i) + src[i * hlen:(i + 1) * hlen]).digest()
        if n % hlen:
            out += hashlib.new(hf, struct.pack(">I", full) + src[full * hlen:]).digest()[:n % hlen]
        return bytes(out)

    d = bytes(ksize)
    for s in range(stripes - 1):
        d = diffuse(bytes(a ^ b for a, b in zip(d, data[s * ksize:(s + 1) * ksize])))
    return bytes(a ^ b for a, b in zip(d, data[(stripes - 1) * ksize:stripes * ksize]))


def _luks2(data):
    import json as _json
    jarea = data[4096:0x1000 + 12288]
    try:
        hdr = _json.loads(jarea.split(b"\x00", 1)[0].decode("utf-8", "replace"))
    except ValueError:
        # JSON ada tepat setelah 4096; cari '{' .. '}'
        start = data.find(b"{", 4096)
        end = data.rfind(b"}", start, 0x20000) + 1
        hdr = _json.loads(data[start:end].decode("utf-8", "replace"))
    digests = hdr.get("digests", {})
    keyslots = hdr.get("keyslots", {})
    tries = []
    for sid, slot in keyslots.items():
        kdf = slot.get("kdf", {})
        af = slot.get("af", {})
        area = slot.get("area", {})
        dig = next((d for d in digests.values() if sid in d.get("keyslots", [])), None)
        if dig:
            tries.append((kdf, af, area, dig, slot))
    if not tries:
        raise FormatError("tidak ada keyslot LUKS2")
    import base64

    def verify(pw):
        pwb = pw.encode("utf-8", "replace")
        for kdf, af, area, dig, slot in tries:
            ks = int(slot["key_size"])
            salt = base64.b64decode(kdf["salt"])
            if kdf["type"] == "argon2id" or kdf["type"] == "argon2i":
                from argon2.low_level import hash_secret_raw, Type
                t = Type.ID if kdf["type"] == "argon2id" else Type.I
                pwk = hash_secret_raw(pwb, salt, kdf["time"], kdf["memory"], kdf["cpus"], ks, t)
            else:
                pwk = hashlib.pbkdf2_hmac(kdf["hash"], pwb, salt, kdf["iterations"], ks)
            stripes = af["stripes"]
            off = int(area["offset"])
            km = data[off:off + ks * stripes]
            enc = area.get("encryption", "aes-xts-plain64")
            cparts = enc.split("-")
            mk = _af_merge(_decrypt_keymaterial(km, pwk, cparts[0], cparts[1] if len(cparts) > 1 else "xts", ks),
                           stripes, ks, af["hash"])
            dsalt = base64.b64decode(dig["salt"])
            dd = base64.b64decode(dig["digest"])
            if dig["type"] == "pbkdf2":
                cand = hashlib.pbkdf2_hmac(dig["hash"], mk, dsalt, dig["iterations"], len(dd))
                if cand == dd:
                    return True
        return False
    return Target("luks2", f"LUKS2 ({len(tries)} keyslot)", verify, lambda: None)


# --- VeraCrypt / TrueCrypt ---------------------------------------------------

VC_KDF = {"sha512": ("sha512", 500000), "sha256": ("sha256", 500000), "whirlpool": ("whirlpool", 500000),
          "ripemd160": ("ripemd160", 655331)}


def veracrypt_unlock(data, system=False):
    """Coba header 512 byte (offset 0 untuk volume standar; coba juga hidden di offset 65536)."""
    headers = [(0, "standar"), (65536, "hidden")]

    def try_header(pw, hoff, prf, iters):
        hdr = data[hoff:hoff + 512]
        if len(hdr) < 512:
            return None
        salt = hdr[:64]
        enc = hdr[64:512]
        try:
            key = hashlib.pbkdf2_hmac(prf, pw.encode("utf-8", "replace"), salt, iters, 64)
        except ValueError:
            return None
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        dec = Cipher(algorithms.AES(key), modes.XTS(b"\x00" * 16)).decryptor()
        pt = dec.update(enc)
        if pt[:4] == b"VERA" or pt[:4] == b"TRUE":
            crc = struct.unpack(">I", pt[8:12])[0]
            import zlib
            if zlib.crc32(pt[192:448]) == crc:
                return pt
        return None

    def verify(pw):
        for hoff, _ in headers:
            for prf, iters in VC_KDF.values():
                if try_header(pw, hoff, prf, iters):
                    return True
        return False
    jh = f"$veracrypt${data[:64].hex()}${data[64:512].hex()}"  # disederhanakan
    return Target("veracrypt", "VeraCrypt/TrueCrypt (AES-XTS, coba beberapa PRF)", verify, lambda: None)
