"""Pembangkit kandidat password dan loop serangan.

Sumber kandidat:
  wordlist   file teks, satu kandidat per baris (format John; '#!comment' dilewati)
  aturan     mutasi sederhana ala John: angka/tahun/simbol di akhir, kapital, l33t
  mask       pola posisi: ?d ?l ?u ?s ?a atau karakter harfiah, mis. 'rahasia?d?d'
"""
import itertools
import string
import sys
import time

SETS = {"d": string.digits, "l": string.ascii_lowercase, "u": string.ascii_uppercase,
        "s": " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", "a": None}
SETS["a"] = SETS["l"] + SETS["u"] + SETS["d"] + SETS["s"]
LEET = {"a": "@4", "e": "3", "i": "1!", "o": "0", "s": "$5", "t": "7", "l": "1", "g": "9", "b": "8"}
SUFFIX = ["", "1", "2", "123", "12", "!", "123!", "@", "01", "007", "69", "2023", "2024", "2025", "#", ".",
          *(str(y) for y in range(2000, 2027))]


def mask_count(mask):
    n, toks = 1, _mask_tokens(mask)
    for t in toks:
        n *= len(SETS[t]) if t in SETS else 1
    return n


def _mask_tokens(mask):
    out, i = [], 0
    while i < len(mask):
        if mask[i] == "?" and i + 1 < len(mask):
            c = mask[i + 1]
            out.append(c if c in SETS else ("?" if c == "?" else c))
            i += 2
        else:
            out.append(("lit", mask[i]))
            i += 1
    return out


def from_mask(mask):
    pools = []
    for t in _mask_tokens(mask):
        if isinstance(t, tuple):
            pools.append(t[1])
        elif t in SETS:
            pools.append(SETS[t])
        else:
            pools.append(t)  # '?' harfiah
    for combo in itertools.product(*pools):
        yield "".join(combo)


def mutate(word, rules):
    yield word
    if not rules:
        return
    seen = {word}

    def add(w):
        if w not in seen:
            seen.add(w)
            return True
        return False

    cap = word.capitalize()
    variants = {word, cap, word.upper(), word.lower()}
    for base in list(variants):
        for suf in SUFFIX:
            w = base + suf
            if add(w):
                yield w
    if "leet" in rules:
        def leet(w, i):
            if i >= len(w):
                yield w
                return
            c = w[i].lower()
            subs = [w[i]] + list(LEET.get(c, ""))
            for s in subs:
                yield from leet(w[:i] + s + w[i + 1:], i + 1)
        if len(word) <= 16:
            for w in leet(word, 0):
                if add(w):
                    yield w


def candidates(wordlist=None, masks=(), rules=(), extra=()):
    for p in extra:
        yield p
    if wordlist:
        with open(wordlist, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                w = line.rstrip("\r\n")
                if w and not w.startswith("#!"):
                    yield from mutate(w, rules)
    for m in masks:
        yield from from_mask(m)


def total(wordlist=None, masks=(), rules=(), extra=()):
    """Perkiraan jumlah kandidat, atau None bila tak terhingga/mahal dihitung."""
    if wordlist and rules:
        return None
    n = len(extra)
    if wordlist:
        with open(wordlist, "rb") as f:
            n += sum(1 for ln in f if ln.strip() and not ln.startswith(b"#!"))
    for m in masks:
        n += mask_count(m)
    return n


def attack(verify, wordlist=None, masks=(), rules=(), extra=(), limit=None, log=None, progress=True):
    """Coba kandidat sampai verify(kandidat) True. Mengembalikan (password, jumlah_dicoba) atau (None, jumlah)."""
    n = 0
    tot = total(wordlist, masks, rules, extra)
    t0 = last = time.monotonic()
    for pw in candidates(wordlist, masks, rules, extra):
        if limit and n >= limit:
            break
        n += 1
        if verify(pw):
            if progress and sys.stderr.isatty():
                sys.stderr.write("\r" + " " * 70 + "\r")
            return pw, n
        if progress and sys.stderr.isatty() and (t := time.monotonic()) - last > 0.5:
            last = t
            rate = n / max(t - t0, 1e-6)
            frac = f" dari {tot}" if tot else ""
            sys.stderr.write(f"\rMencoba {n}{frac} kandidat, {rate:.0f}/s   ")
    if progress and sys.stderr.isatty():
        sys.stderr.write("\r" + " " * 70 + "\r")
    if log:
        log(f"{n} kandidat dicoba, password tidak ditemukan")
    return None, n
