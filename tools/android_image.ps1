# Ambil image mentah (hanya-baca) dari partisi penyimpanan HP Android lewat ADB,
# untuk diproses dengan `pulih recover`/`pulih carve` atau aplikasi GUI Pulih.
#
# SYARAT - baca sebelum memakai:
#   - HP Android MILIK ANDA SENDIRI, sudah dalam kondisi terbuka/bisa diakses,
#     dengan USB debugging aktif (Pengaturan > Opsi pengembang) dan DI-ROOT
#     (akses 'su'). Tanpa root, Android tidak mengizinkan pembacaan mentah
#     /dev/block dari partisi sistem/data - ini batasan keamanan Android
#     sendiri, bukan batasan skrip ini. Skrip ini TIDAK membuka kunci layar,
#     TIDAK melakukan root, dan TIDAK membobol apa pun.
#   - adb.exe ada di PATH (bagian dari Android Platform Tools:
#     https://developer.android.com/tools/releases/platform-tools).
#
# Pemakaian:
#   .\android_image.ps1 list
#   .\android_image.ps1 dump userdata C:\hasil\userdata.img

param(
    [Parameter(Mandatory=$true, Position=0)] [ValidateSet("list","dump")] [string]$Command,
    [Parameter(Position=1)] [string]$Partition,
    [Parameter(Position=2)] [string]$OutFile
)

$ErrorActionPreference = "Stop"

function Say($msg) { Write-Host "[android_image] $msg" }
function Die($msg) { Write-Host "[android_image] GAGAL: $msg" -ForegroundColor Red; exit 1 }

if (-not (Get-Command adb -ErrorAction SilentlyContinue)) {
    Die "adb tidak ditemukan di PATH. Pasang Android Platform Tools dulu."
}

$devs = (adb devices) -split "`n" | Select-String "\tdevice$"
if (-not $devs) {
    Die "Tidak ada perangkat Android yang terdeteksi/berwenang (cek 'adb devices', dan konfirmasi dialog otorisasi USB debugging di layar HP)."
}

$idCheck = adb shell su -c "id" 2>$null
if (-not $idCheck -or $LASTEXITCODE -ne 0) {
    Die "Akses root ('su') tidak tersedia di HP ini. Imaging partisi mentah memerlukan HP yang sudah di-root."
}

if ($Command -eq "list") {
    Say "Partisi yang terdeteksi (lewat /dev/block/bootdevice/by-name):"
    $out = adb shell su -c "ls -la /dev/block/bootdevice/by-name/ 2>/dev/null; ls -la /dev/block/platform/*/by-name/ 2>/dev/null"
    if (-not $out) { Die "Tidak bisa membaca daftar partisi. Cek manual lewat 'adb shell su -c `"ls /dev/block`"'." }
    $out
    exit 0
}

# dump
if (-not $Partition -or -not $OutFile) { Die "Pemakaian: android_image.ps1 dump <nama-partisi> <file-output.img>" }
if (Test-Path $OutFile) { Die "File output '$OutFile' sudah ada - pilih nama baru supaya tidak menimpa hasil lama." }

Say "Mencari path blok untuk partisi '$Partition'..."
$blockpath = (adb shell su -c "readlink -f /dev/block/bootdevice/by-name/$Partition 2>/dev/null; readlink -f /dev/block/platform/*/by-name/$Partition 2>/dev/null").Trim()
if (-not $blockpath) { Die "Partisi '$Partition' tidak ditemukan. Jalankan 'android_image.ps1 list' dulu untuk melihat nama yang tersedia." }
Say "Partisi '$Partition' -> $blockpath"

Say "Menghitung hash sumber di HP (sebelum disalin, untuk verifikasi integritas)..."
$hashBefore = ((adb shell su -c "sha256sum $blockpath") -split "\s+")[0].Trim()
Say "SHA-256 di HP: $hashBefore"

Say "Menyalin image (hanya-baca di sisi HP) ke: $OutFile"
$outDir = Split-Path -Parent $OutFile
if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }
# exec-out mengalirkan byte biner apa adanya lewat stdout; redirect langsung ke file.
cmd /c "adb exec-out su -c `"dd if=$blockpath bs=4M 2>/dev/null`" > `"$OutFile`""

Say "Menghitung hash hasil salinan di komputer..."
$hashAfter = (Get-FileHash -Algorithm SHA256 $OutFile).Hash.ToLower()
Say "SHA-256 hasil salin: $hashAfter"

if ($hashBefore -eq $hashAfter) {
    Say "COCOK - image utuh, tidak berubah selama proses penyalinan."
    Say "Selesai. Proses lanjut dengan: pulih recover `"$OutFile`" -o hasil\"
} else {
    Die "TIDAK COCOK! Image mungkin rusak/terpotong saat disalin. Jangan dipakai sebagai barang bukti, ulangi proses ini."
}
