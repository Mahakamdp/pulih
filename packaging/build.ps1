# Build lokal Pulih.exe + installer di Windows.
# Syarat: Windows 10/11 x64, Python 3.11/3.12 (dari python.org, bukan Microsoft Store),
# Visual C++ Build Tools (untuk pytsk3/pycryptodome bila tidak ada wheel siap pakai),
# dan, untuk tahap installer, Inno Setup (ISCC.exe ada di PATH atau di lokasi default).
#
# Jalankan dari root repo:
#   powershell -ExecutionPolicy Bypass -File packaging\build.ps1

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "== 1) Membuat virtualenv build ==" -ForegroundColor Cyan
python -m venv .venv-build
. .\.venv-build\Scripts\Activate.ps1

Write-Host "== 2) Memasang Pulih + GUI + PyInstaller ==" -ForegroundColor Cyan
python -m pip install --upgrade pip
pip install .[gui]
pip install pyinstaller

Write-Host "== 3) Membersihkan build lama ==" -ForegroundColor Cyan
Remove-Item -Recurse -Force build, dist -ErrorAction SilentlyContinue

Write-Host "== 4) Menjalankan PyInstaller ==" -ForegroundColor Cyan
pyinstaller packaging\pulih.spec --noconfirm

if (-not (Test-Path "dist\Pulih\Pulih.exe")) {
    throw "Build gagal: dist\Pulih\Pulih.exe tidak ditemukan."
}
Write-Host "Berhasil: dist\Pulih\Pulih.exe" -ForegroundColor Green

Write-Host "== 5) Membuat installer (Inno Setup) ==" -ForegroundColor Cyan
$iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if (-not $iscc) {
    $candidate = "$Env:ProgramFiles(x86)\Inno Setup 6\ISCC.exe"
    if (Test-Path $candidate) { $iscc = $candidate }
}
if ($iscc) {
    & $iscc packaging\installer.iss
    Write-Host "Installer selesai di dist-installer\Pulih-Setup-0.4.0.exe" -ForegroundColor Green
} else {
    Write-Host "Inno Setup (ISCC.exe) tidak ditemukan - lewati pembuatan installer." -ForegroundColor Yellow
    Write-Host "Pasang dari https://jrsoftware.org/isinfo.php lalu jalankan ulang skrip ini," -ForegroundColor Yellow
    Write-Host "atau jalankan manual: ISCC.exe packaging\installer.iss" -ForegroundColor Yellow
}
