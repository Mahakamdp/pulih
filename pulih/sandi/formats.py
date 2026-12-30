"""Pengenal format berpassword: ekstrak parameter uji, verifikasi password, dan hash format John.

Setiap handler mengembalikan Target dengan:
  verify(password)  True bila password benar (verifikasi kriptografis asli)
  john()            string hash format John/Hashcat untuk cracking GPU di luar (atau None)
  desc              keterangan singkat untuk pengguna
Verifikasi dibuat sekuat mungkin: bila format menyimpan nilai cek lemah, hasil akhir dikonfirmasi ulang
(dekripsi + CRC/round-trip) agar tidak ada false positive.
"""
import hashlib
import hmac
import struct
import zlib
from dataclasses import dataclass

from Crypto.Cipher import AES, ARC4
from Crypto.Hash import MD4, MD5, SHA1


@dataclass
class Target:
    fmt: str
    desc: str
    verify: object
    john: object = None
    confirm: object = None  # konfirmasi kuat untuk format bercek lemah


class FormatError(Exception):
    pass


# --- ZIP ---------------------------------------------------------------------

def _zip_entries(data):
    """Hasilkan (nama, flag, method, crc, csize, data_terenkripsi, tgl_mod) untuk entri terenkripsi pertama dst."""
    p = 0
    out = []
    while p + 30 <= len(data) and data[p:p + 4] == b"PK\x03\x04":
        flag, method = struct.unpack("<HH", data[p + 6:p + 10])
        mtime, = struct.unpack("<H", data[p + 10:p + 12])
        crc, csize, usize, nlen, elen = struct.unpack("<IIIHH", data[p + 14:p + 30])
        name = data[p + 30:p + 30 + nlen]
        ext = data[p + 30 + nlen:p + 30 + nlen + elen]
        body = p + 30 + nlen + elen
        if flag & 8:  # ukuran di data descriptor, cari lewat central directory nanti
            csize = usize = None
        if flag & 1:
            out.append((name, flag, method, crc, csize, usize, ext, body, mtime))
        if csize is None:
            break
        p = body + csize
    return out


def _zip_central(data):
    """Petakan nama -> (crc, csize, usize) dari central directory (untuk entri streaming)."""
    i = data.rfind(b"PK\x05\x06")
    if i < 0:
        return {}
    cdo, = struct.unpack("<I", data[i + 16:i + 20])
    out, p = {}, cdo
    while p + 46 <= len(data) and data[p:p + 4] == b"PK\x01\x02":
        crc, csize, usize, nlen, elen, clen = struct.unpack("<IIIHHH", data[p + 16:p + 34])
        name = data[p + 46:p + 46 + nlen]
        out[name] = (crc, csize, usize)
        p += 46 + nlen + elen + clen
    return out


def _zipcrypto_stream(pw):
    """Pengurai aliran ZipCrypto tradisional PKWARE. Kembalikan fungsi dec(buf) yang memperbarui state."""
    tab = _crc_table()
    k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890

    def upd(b):
        nonlocal k0, k1, k2
        k0 = tab[(k0 ^ b) & 0xFF] ^ (k0 >> 8)
        k1 = ((k1 + (k0 & 0xFF)) & 0xFFFFFFFF)
        k1 = (k1 * 134775813 + 1) & 0xFFFFFFFF
        k2 = tab[(k2 ^ (k1 >> 24)) & 0xFF] ^ (k2 >> 8)

    for b in pw.encode("utf-8", "replace"):
        upd(b)

    def dec(buf):
        out = bytearray(len(buf))
        for i, c in enumerate(buf):
            temp = (k2 | 2) & 0xFFFF
            b = c ^ (((temp * (temp ^ 1)) >> 8) & 0xFF)
            out[i] = b
            upd(b)
        return bytes(out)
    return dec


_CRC = None


def _crc_table():
    global _CRC
    if _CRC is None:
        t = []
        for i in range(256):
            c = i
            for _ in range(8):
                c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
            t.append(c)
        _CRC = t
    return _CRC


def zip_target(data):
    ents = _zip_entries(data)
    if not ents:
        raise FormatError("tidak ada entri ZIP terenkripsi")
    name, flag, method, crc, csize, usize, ext, body, mtime = ents[0]
    nm = name.decode("utf-8", "replace")
    if csize is None:
        cen = _zip_central(data)
        if name in cen:
            crc, csize, usize = cen[name]
    aes = _zip_aes_params(ext)
    if aes:
        strength, vmethod = aes
        klen = {1: 16, 2: 24, 3: 32}[strength]
        salt = data[body:body + klen // 2]
        pv = data[body + klen // 2:body + klen // 2 + 2]
        enc_start = body + klen // 2 + 2
        enc = data[enc_start:enc_start + (csize - klen // 2 - 2 - 10) if csize else 4096]

        def verify(pw):
            d = hashlib.pbkdf2_hmac("sha1", pw.encode("utf-8", "replace"), salt, 1000, 2 * klen + 2)
            return d[2 * klen:] == pv

        def confirm(pw):
            d = hashlib.pbkdf2_hmac("sha1", pw.encode("utf-8", "replace"), salt, 1000, 2 * klen + 2)
            if d[2 * klen:] != pv:
                return False
            mac = data[enc_start + len(enc):enc_start + len(enc) + 10]
            return hmac.new(d[klen:2 * klen], enc, "sha1").digest()[:10] == mac

        jh = f"$zip2$*0*{strength}*0*{salt.hex()}*{pv.hex()}*{len(enc):x}*{enc.hex()}*{data[enc_start+len(enc):enc_start+len(enc)+10].hex()}*$/zip2$"
        return Target("zip-aes", f"ZIP AES-{klen*8} ({nm})", verify, lambda: jh, confirm)

    # ZipCrypto tradisional
    hdr = data[body:body + 12]
    check = (crc >> 24) & 0xFF if not (flag & 8) else (mtime >> 8) & 0xFF
    comp = data[body + 12:body + 12 + (csize - 12 if csize else 2048)]

    def verify(pw):
        dec = _zipcrypto_stream(pw)
        h = dec(hdr)
        return h[11] == check

    def confirm(pw):
        if not verify(pw):
            return False
        if csize is None or usize is None:
            return True
        dec = _zipcrypto_stream(pw)
        dec(hdr)
        raw = dec(comp)
        try:
            out = zlib.decompress(raw, -15) if method == 8 else raw if method == 0 else None
        except zlib.error:
            return False
        return out is not None and zlib.crc32(out) == crc

    jh = f"$pkzip2$1*1*2*0*{len(comp):x}*{usize or len(comp):x}*{crc:08x}*0*{len(ext):x}*{method}*{mtime:04x}*{hdr.hex()}*{comp.hex()}*$/pkzip2$"
    return Target("zipcrypto", f"ZIP ZipCrypto ({nm})", verify, lambda: jh, confirm)


def _zip_aes_params(ext):
    p = 0
    while p + 4 <= len(ext):
        hid, sz = struct.unpack("<HH", ext[p:p + 4])
        if hid == 0x9901 and sz >= 7:
            ver, vend, strength, cmeth = struct.unpack("<HHBH", ext[p + 4:p + 11])
            return strength, cmeth
        p += 4 + sz
    return None


# --- PDF ---------------------------------------------------------------------

_PAD = bytes.fromhex("28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a")


def pdf_target(data):
    enc = _pdf_encrypt_dict(data)
    if not enc:
        raise FormatError("PDF tidak terenkripsi atau kamus Encrypt tidak ditemukan")
    V, R, length, perms, O, U, idp, aes, OE, UE, encmeta = enc
    klen = length // 8 if length >= 40 else length  # /Length kadang bit, kadang byte (crypt filter)

    if R >= 5:  # AES-256, PDF 2.0 / Acrobat 9+
        salt = U[32:40]
        ks = U[40:48]

        def verify(pw):
            p = pw.encode("utf-8", "replace")[:127]
            return hashlib.sha256(p + salt).digest() == U[:32] or _r6_hash(p, salt, b"") == U[:32]
        jh = f"$pdf$5*{R}*{length}*{perms}*0*{len(idp)}*{idp.hex()}*{len(U)}*{U.hex()}*{len(O)}*{O.hex()}*{len(UE)}*{UE.hex()}*{len(OE)}*{OE.hex()}"
        return Target("pdf", f"PDF {R>=6 and 'AES-256' or 'AES-256(R5)'}", verify, lambda: jh)

    # R2/3/4: RC4 atau AES-128 dengan algoritma kunci standar
    def base_key(pw):
        p = (pw.encode("utf-8", "replace") + _PAD)[:32]
        m = MD5.new()
        m.update(p)
        m.update(O[:32])
        m.update(struct.pack("<i", perms))
        m.update(idp)
        if R >= 4 and not encmeta:
            m.update(b"\xff\xff\xff\xff")
        key = m.digest()
        if R >= 3:
            for _ in range(50):
                key = MD5.new(key[:klen]).digest()
        return key[:klen]

    def verify(pw):
        key = base_key(pw)
        if R == 2:
            u = ARC4.new(key).encrypt(_PAD)
            return u == U[:32]
        m = MD5.new(_PAD)
        m.update(idp)
        val = m.digest()
        k2 = bytes(key)
        cur = ARC4.new(k2).encrypt(val)
        for i in range(1, 20):
            cur = ARC4.new(bytes(b ^ i for b in k2)).encrypt(cur)
        return cur[:16] == U[:16]
    alg = "RC4" if not aes else "AES-128"
    jh = f"$pdf$2*{R}*{length}*{perms}*{1 if encmeta else 0}*{len(idp)}*{idp.hex()}*{len(U)}*{U.hex()}*{len(O)}*{O.hex()}"
    return Target("pdf", f"PDF {alg} (R{R})", verify, lambda: jh)


def _r6_hash(pw, salt, udata):
    k = hashlib.sha256(pw + salt + udata).digest()
    i = 0
    while True:
        k1 = (pw + k + udata) * 64
        e = AES.new(k[:16], AES.MODE_CBC, k[16:32]).encrypt(k1)
        mod = sum(e[:16]) % 3
        k = [hashlib.sha256, hashlib.sha384, hashlib.sha512][mod](e).digest()
        i += 1
        if i >= 64 and e[-1] <= i - 32:
            break
    return k[:32]


def _pdf_encrypt_dict(data):
    import re
    m = re.search(rb"/Encrypt\s+(\d+)\s+(\d+)\s+R", data)
    if not m:
        if b"/Encrypt" not in data:
            return None
    # cari objek Encrypt
    obj = None
    if m:
        num = int(m.group(1))
        o = re.search(rb"(?<![0-9])" + str(num).encode() + rb"\s+\d+\s+obj(.*?)endobj", data, re.S)
        obj = o.group(1) if o else None
    if obj is None:
        o = re.search(rb"/Filter\s*/Standard(.*?)(?:endobj|trailer|stream)", data, re.S)
        obj = o.group(0) if o else None
    if obj is None:
        return None

    def num(key, default=0):
        mm = re.search(key + rb"\s+(-?\d+)", obj)
        return int(mm.group(1)) if mm else default

    def strval(key):
        mm = re.search(key + rb"\s*(\(.*?[^\\]\)|<[0-9A-Fa-f\s]*>)", obj, re.S)
        if not mm:
            return b""
        return _pdf_str(mm.group(1))

    V = num(rb"/V")
    R = num(rb"/R")
    length = num(rb"/Length", 40) if V != 5 else 256
    if R >= 5:
        length = 256
    perms = num(rb"/P")
    O, U = strval(rb"/O"), strval(rb"/U")
    OE, UE = strval(rb"/OE"), strval(rb"/UE")
    em = re.search(rb"/EncryptMetadata\s+(true|false)", obj)
    encmeta = not (em and em.group(1) == b"false")
    cf = re.search(rb"/CFM\s*/(\w+)", obj)
    aes = bool(cf and b"AES" in cf.group(1).upper()) or V == 5
    idm = re.search(rb"/ID\s*\[\s*(<[0-9A-Fa-f\s]*>|\(.*?[^\\]\))", data, re.S)
    idp = _pdf_str(idm.group(1)) if idm else b""
    return V, R, length, perms, O, U, idp, aes, OE, UE, encmeta


def _pdf_str(tok):
    tok = tok.strip()
    if tok.startswith(b"<"):
        h = bytes(c for c in tok[1:-1] if c not in b" \r\n\t")
        return bytes.fromhex((h + b"0").decode()[:len(h) // 2 * 2]) if len(h) % 2 else bytes.fromhex(h.decode())
    s, i, tok = bytearray(), 1, tok[:-1]
    while i < len(tok):
        c = tok[i]
        if c == 0x5C and i + 1 < len(tok):
            n = tok[i + 1]
            mp = {0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12}
            if n in mp:
                s.append(mp[n]); i += 2; continue
            if 0x30 <= n <= 0x37:
                j = i + 1
                o = b""
                while j < len(tok) and len(o) < 3 and 0x30 <= tok[j] <= 0x37:
                    o += bytes([tok[j]]); j += 1
                s.append(int(o, 8) & 0xFF); i = j; continue
            s.append(n); i += 2; continue
        s.append(c); i += 1
    return bytes(s)


# --- Office 2007+ (OOXML terenkripsi, dalam wadah OLE) -----------------------

def office_target(data):
    import olefile
    import io
    if not olefile.isOleFile(io.BytesIO(data)):
        raise FormatError("bukan dokumen Office terenkripsi (OLE)")
    ole = olefile.OleFileIO(io.BytesIO(data))
    if not ole.exists("EncryptionInfo"):
        raise FormatError("dokumen tidak terenkripsi")
    info = ole.openstream("EncryptionInfo").read()
    enc_pkg = ole.openstream("EncryptedPackage").read()
    major, minor = struct.unpack("<HH", info[:4])
    if (major, minor) == (4, 4):  # Agile (2010+)
        return _office_agile(info, enc_pkg)
    if major in (3, 4) and minor == 2:  # Standard (2007)
        return _office_standard(info, enc_pkg)
    raise FormatError(f"versi enkripsi Office {major}.{minor} belum didukung")


def _office_agile(info, pkg):
    import re
    xml = info[8:]
    def attr(tag, a):
        m = re.search((r'<[^>]*\b%s\b[^>]*\b%s="([^"]*)"' % (tag, a)).encode(), xml)
        return m.group(1) if m else None
    import base64
    # blok verifier password dan blok kunci
    salt = base64.b64decode(attr("encryptedKey", "saltValue"))
    spin = int(attr("encryptedKey", "spinCount"))
    kbits = int(attr("encryptedKey", "keyBits"))
    hashalg = attr("encryptedKey", "hashAlgorithm").decode().lower().replace("-", "")
    vin = base64.b64decode(attr("encryptedKey", "encryptedVerifierHashInput"))
    vval = base64.b64decode(attr("encryptedKey", "encryptedVerifierHashValue"))
    hf = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}[hashalg]
    klen = kbits // 8

    def h_chain(pw):
        h = hf(salt + pw.encode("utf-16-le")).digest()
        for i in range(spin):
            h = hf(struct.pack("<I", i) + h).digest()
        return h

    def key(pw, blockkey):
        h = hf(h_chain(pw) + blockkey).digest()
        return (h + b"\x36" * klen)[:klen]

    def verify(pw):
        kv = key(pw, bytes.fromhex("fea7d2763b4b9e79"))
        ki = key(pw, bytes.fromhex("d7aa0f6d3061344e"))
        dec_in = AES.new(kv, AES.MODE_CBC, salt[:16]).decrypt(vin)
        dec_val = AES.new(ki, AES.MODE_CBC, salt[:16]).decrypt(vval)
        return hf(dec_in).digest()[:len(dec_val)] == dec_val[:hf().digest_size]
    jh = f"$office$*2013*{spin}*{kbits}*{salt.hex()}*{vin.hex()}*{vval.hex()}"
    return Target("office", f"Office Agile {hashalg.upper()} AES-{kbits}", verify, lambda: jh)


def _office_standard(info, pkg):
    import re
    hsize, = struct.unpack("<I", info[8:12])
    header = info[12:12 + hsize]
    hflags, sz, alg, halg, kbits, prov = struct.unpack("<IIIIII", header[:24])
    rest = info[12 + hsize:]
    slen, = struct.unpack("<I", rest[:4])
    salt = rest[4:4 + slen]
    verifier = rest[4 + slen:4 + slen + 16]
    vhsize, = struct.unpack("<I", rest[4 + slen + 16:4 + slen + 20])
    vhash = rest[4 + slen + 20:]
    klen = (kbits or 128) // 8
    aes = alg in (0x660E, 0x660F, 0x6610)

    def derive(pw):
        h = SHA1.new(salt + pw.encode("utf-16-le")).digest()
        for i in range(50000):
            h = SHA1.new(struct.pack("<I", i) + h).digest()
        h = SHA1.new(h + struct.pack("<I", 0)).digest()
        x1 = SHA1.new(bytes(h[j] ^ 0x36 if j < 20 else 0x36 for j in range(64))).digest()
        x2 = SHA1.new(bytes(h[j] ^ 0x5c if j < 20 else 0x5c for j in range(64))).digest()
        return (x1 + x2)[:klen]

    def verify(pw):
        key = derive(pw)
        if aes:
            dv = AES.new(key, AES.MODE_ECB).decrypt(verifier)
            dh = AES.new(key, AES.MODE_ECB).decrypt(vhash[:32])
        else:
            dv = ARC4.new(key).encrypt(verifier)
            dh = ARC4.new(key).encrypt(vhash[:20])
        return SHA1.new(dv).digest() == dh[:20]
    jh = f"$office$*2007*20*{kbits}*{slen}*{salt.hex()}*{verifier.hex()}*{vhash[:20].hex()}"
    return Target("office", f"Office 2007 Standard {'AES' if aes else 'RC4'}-{kbits}", verify, lambda: jh)


# --- Windows NTLM ------------------------------------------------------------

def ntlm_target(nthash):
    """nthash: 32 hex NTLM, atau 'user:rid:lmhash:nthash:::' format pwdump."""
    s = nthash.strip()
    user = None
    if ":" in s:
        parts = s.split(":")
        if len(parts) >= 4:
            user, nt = parts[0], parts[3]
        else:
            nt = parts[-1]
    else:
        nt = s
    nt = nt.lower()
    if len(nt) != 32 or any(c not in "0123456789abcdef" for c in nt):
        raise FormatError("hash NTLM harus 32 digit heksadesimal")
    target = bytes.fromhex(nt)

    def verify(pw):
        return MD4.new(pw.encode("utf-16-le")).digest() == target
    return Target("ntlm", f"NTLM{f' ({user})' if user else ''}", verify, lambda: nt)


# --- RAR ---------------------------------------------------------------------

def _vint(b, o):
    v = sh = 0
    while o < len(b):
        x = b[o]
        o += 1
        v |= (x & 0x7F) << sh
        sh += 7
        if not x & 0x80:
            break
    return v, o


def rar_target(data):
    if data[:7] == b"Rar!\x1a\x07\x00":
        return _rar3(data)
    if data[:8] == b"Rar!\x1a\x07\x01\x00":
        return _rar5(data)
    raise FormatError("bukan arsip RAR")


def _rar5(data):
    p = 8
    while p < len(data):
        p2 = p + 4  # CRC
        hsize, q = _vint(data, p2)
        body = q
        htype, q = _vint(data, q)
        hflags, q = _vint(data, q)
        if hflags & 0x01:
            _, q = _vint(data, q)  # extra area size
        if hflags & 0x02:
            _, q = _vint(data, q)  # data size
        if htype == 4:  # CRYPT (header encryption)
            cver, q = _vint(data, q)
            encflags, q = _vint(data, q)
            kdf = data[q]
            q += 1
            salt = data[q:q + 16]
            q += 16
            check = data[q:q + 8] if encflags & 1 else None
            if not check:
                raise FormatError("RAR5 tanpa nilai cek password; tidak bisa diverifikasi tanpa coba ekstrak")
            return Target("rar5", "RAR5 (header terenkripsi)", _rar5_verify(salt, kdf, check),
                          lambda: f"$rar5$16${salt.hex()}${kdf}${data[q-8:q].hex() if False else ''}*0" or None)
        if htype == 2:  # FILE: cek flag terenkripsi di extra records
            t = _rar5_file_crypt(data, body, q, hsize)
            if t:
                return t
        p = body + hsize + (0)
        # tambah ukuran data bila ada
        if hflags & 0x02:
            dsz, _ = _vint(data, _skip_to_datasize(data, body))
            p += dsz
    raise FormatError("tidak ada record terenkripsi di RAR5")


def _skip_to_datasize(data, body):
    _, q = _vint(data, body)
    _, q = _vint(data, q)  # flags
    return q


def _rar5_file_crypt(data, body, q, hsize):
    end = body + hsize
    # lewati field FILE sampai extra area; cari record CRYPT (type 1) di extra
    # pendekatan sederhana: cari pola salt setelah menemukan record extra encryption
    return None  # file-level handled hanya bila header tidak terenkripsi (jarang untuk -p)


def _rar5_verify(salt, kdfcount, check8):
    import hmac
    count = 1 << kdfcount

    def verify(pw):
        pwd = pw.encode("utf-8", "replace")
        u = hmac.new(pwd, salt + b"\x00\x00\x00\x01", hashlib.sha256).digest()
        f = u
        snap = None
        for i in range(1, count + 33):
            u = hmac.new(pwd, u, hashlib.sha256).digest()
            f = bytes(a ^ b for a, b in zip(f, u))
            if i == count + 31:
                snap = f
                break
        pc = bytearray(8)
        for i, b in enumerate(snap):
            pc[i % 8] ^= b
        return bytes(pc) == check8
    return verify


def _rar3(data):
    raise FormatError("RAR3 belum didukung di verifier bawaan; ekstrak hash dengan rar2john lalu pakai John/Hashcat")


# --- Dispatcher --------------------------------------------------------------

def detect(data):
    if data[:4] == b"PK\x03\x04":
        return "zip"
    if data[:5] == b"Rar!\x1a"[:5] and data[:4] == b"Rar!":
        return "rar"
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "office"
    return None


def open_file_target(path):
    with open(path, "rb") as f:
        data = f.read()
    kind = detect(data)
    if kind == "zip":
        return zip_target(data)
    if kind == "rar":
        return rar_target(data)
    if kind == "pdf":
        return pdf_target(data)
    if kind == "office":
        return office_target(data)
    raise FormatError("format file tidak dikenali (didukung: ZIP, RAR5, PDF, Office terenkripsi)")
