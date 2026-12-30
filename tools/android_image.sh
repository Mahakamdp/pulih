#!/usr/bin/env bash
# Ambil image mentah (hanya-baca) dari partisi penyimpanan HP Android lewat ADB,
# untuk diproses dengan `pulih recover`/`pulih carve`.
#
# SYARAT:
#   - HP Android MILIK ANDA SENDIRI, sudah dalam kondisi terbuka/bisa diakses,
#     dengan USB debugging aktif (Pengaturan > Opsi pengembang) dan di-ROOT
#     (akses `su`). Tanpa root, Android tidak mengizinkan pembacaan mentah
#     /dev/block dari partisi sistem/data - ini bukan batasan skrip ini, tapi
#     batasan keamanan Android sendiri. Skrip ini TIDAK membuka kunci layar,
#     TIDAK melakukan root, dan TIDAK membobol apa pun.
#   - `adb` terpasang di komputer dan ada di PATH (bagian dari Android Platform
#     Tools: https://developer.android.com/tools/releases/platform-tools).
#
# Pemakaian:
#   ./android_image.sh list                 daftar partisi yang tersedia di HP
#   ./android_image.sh dump <partisi> <out.img>   ambil image satu partisi
#
# Contoh partisi yang umum dicari untuk pemulihan data pengguna:
#   userdata   - data aplikasi & file pengguna (ext4 atau F2FS tergantung HP)
#   sdcard     - penyimpanan internal yang dipakai sebagai "kartu SD" (biasanya
#                hanya bisa diakses lewat MTP/adb pull, bukan blok mentah)
set -euo pipefail

say() { echo "[android_image] $*" >&2; }
die() { say "GAGAL: $*"; exit 1; }

command -v adb >/dev/null || die "adb tidak ditemukan di PATH. Pasang Android Platform Tools dulu."

DEV_COUNT=$(adb devices | grep -c -w "device" || true)
[ "$DEV_COUNT" -ge 1 ] || die "Tidak ada perangkat Android yang terdeteksi/berwenang (cek 'adb devices', dan konfirmasi dialog otorisasi USB debugging di layar HP)."

adb shell su -c "id" >/dev/null 2>&1 || die "Akses root ('su') tidak tersedia di HP ini. Imaging partisi mentah memerlukan HP yang sudah di-root."

cmd="${1:-}"
case "$cmd" in
  list)
    say "Partisi yang terdeteksi (lewat /dev/block/bootdevice/by-name):"
    adb shell su -c "ls -la /dev/block/bootdevice/by-name/ 2>/dev/null || ls -la /dev/block/platform/*/by-name/ 2>/dev/null" \
      || die "Tidak bisa membaca daftar partisi. Struktur /dev/block HP ini mungkin berbeda - cek manual lewat 'adb shell su -c \"ls /dev/block\"'."
    ;;
  dump)
    part="${2:-}"; out="${3:-}"
    [ -n "$part" ] && [ -n "$out" ] || die "Pemakaian: $0 dump <nama-partisi> <file-output.img>"
    [ -e "$out" ] && die "File output '$out' sudah ada - pilih nama baru supaya tidak menimpa hasil lama."

    say "Mencari path blok untuk partisi '$part'..."
    blockpath=$(adb shell su -c "readlink -f /dev/block/bootdevice/by-name/$part 2>/dev/null || readlink -f /dev/block/platform/*/by-name/$part 2>/dev/null" | tr -d '\r')
    [ -n "$blockpath" ] || die "Partisi '$part' tidak ditemukan. Jalankan '$0 list' dulu untuk melihat nama yang tersedia."
    say "Partisi '$part' -> $blockpath"

    say "Menghitung hash sumber di HP (sebelum disalin, untuk verifikasi integritas)..."
    hash_before=$(adb shell su -c "sha256sum $blockpath" | awk '{print $1}' | tr -d '\r')
    say "SHA-256 di HP: $hash_before"

    say "Menyalin image (hanya-baca di sisi HP) ke: $out"
    adb exec-out su -c "dd if=$blockpath bs=4M 2>/dev/null" > "$out"

    say "Menghitung hash hasil salinan di komputer..."
    hash_after=$(sha256sum "$out" | awk '{print $1}')
    say "SHA-256 hasil salin: $hash_after"

    if [ "$hash_before" = "$hash_after" ]; then
      say "COCOK - image utuh, tidak berubah selama proses penyalinan."
    else
      die "TIDAK COCOK! Image mungkin rusak/terpotong saat disalin. Jangan dipakai sebagai barang bukti, ulangi proses ini."
    fi
    say "Selesai. Proses lanjut dengan: pulih recover \"$out\" -o hasil/"
    ;;
  *)
    die "Perintah tidak dikenal. Pakai: $0 list   atau   $0 dump <partisi> <out.img>"
    ;;
esac
