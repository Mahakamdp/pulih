# PyInstaller spec untuk Pulih GUI (Windows).
# Jalankan di Windows: pyinstaller packaging/pulih.spec --noconfirm
#
# Catatan:
# - pytsk3, pycryptodome, cryptography, simplejpeg, av, argon2-cffi membawa
#   ekstensi native: harus dibangun/diinstal di lingkungan Windows yang sama
#   (lihat packaging/build.ps1).
# - pywebview di Windows memakai WebView2 (Edge) bawaan OS, bukan GTK/Qt,
#   sehingga tidak perlu dependensi GUI tambahan selain paket "pywebview".

import sys
from pathlib import Path

block_cipher = None

ROOT = Path(__file__).resolve().parent.parent
GUI_ASSETS = ROOT / "gui" / "assets"

a = Analysis(
    [str(ROOT / "gui" / "app.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[
        (str(GUI_ASSETS), "gui/assets"),
    ],
    hiddenimports=[
        "pulih",
        "pulih.cli",
        "pulih.source",
        "pulih.formats",
        "pulih.carve",
        "pulih.reassemble",
        "pulih.fs",
        "pulih.journal",
        "pulih.case",
        "pulih.check",
        "pulih.report",
        "pulih.sandi",
        "pulih.sandi.engine",
        "pulih.sandi.formats",
        "pulih.sandi.disk",
        "pulih.sandi.cli",
        "pytsk3",
        "av",
        "simplejpeg",
        "pikepdf",
        "olefile",
        "Crypto",
        "Crypto.Cipher",
        "Crypto.Hash",
        "Crypto.Protocol.KDF",
        "cryptography",
        "argon2",
        "webview",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    cipher=block_cipher,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="Pulih",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon=str(ROOT / "packaging" / "pulih.ico") if (ROOT / "packaging" / "pulih.ico").exists() else None,
)
