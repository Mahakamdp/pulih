# Pulih 0.3.0

Alat baris perintah untuk memulihkan file terhapus dari image forensik atau media penyimpanan. Sumber selalu dibuka hanya-baca.

Setiap hasil diuji isinya, lalu ditempatkan di folder menurut keutuhannya. Pulih bekerja dengan tiga cara:

- **Undelete** membaca metadata filesystem, sehingga nama, folder, dan waktu file ikut pulih.
- **Jurnal ext3/ext4** mengambil salinan lama inode dan direktori, sehingga file yang penunjuk bloknya sudah dihapus tetap pulih beserta namanya.
- **Carving** mengenali file dari isinya, untuk kasus ketika metadata sudah hilang atau media diformat ulang.

Pulih tidak membuka kunci, password, atau enkripsi. Volume BitLocker dan LUKS dideteksi lalu dilaporkan.

## Pemasangan

Perlu Python 3.11 atau lebih baru. Jalankan dari folder ini:

```
python3 -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install ".[ewf]"          # [ewf] menambah dukungan E01
```

## Pemakaian

Buat image dulu (misalnya dengan ddrescue, Guymager, atau FTK Imager), lalu bekerja dari image itu.

```
# Lihat partisi dan filesystem
pulih info bukti.E01

# Undelete lalu carving
pulih recover bukti.dd -o /media/hasil/kasus01 --case 01/2026 --evidence BB-01 --examiner "Nama"

# Hanya carving, hanya format tertentu, seluruh isi sumber
pulih carve bukti.dd -o hasil_foto --types jpg,png,heic --scope all

# Pastikan hasil belum berubah
pulih verify /media/hasil/kasus01
```

| Opsi | Kegunaan |
|---|---|
| `--scope unalloc` / `all` | Hanya ruang kosong (default), atau seluruh sumber. Pilih `all` untuk mencari di slack space atau di dalam file aktif |
| `--align 512` / `4096` / `1` | Kelipatan offset awal file. `1` menemukan file yang tertanam di posisi sembarang, tetapi lebih lambat dan lebih banyak salah kenal |
| `--max-size 500M` | Batas ukuran per file (default 4G) |
| `--no-source-hash` | Melewati hash sumber. Jangan dipakai untuk barang bukti |

Kode keluar: 0 berhasil, 1 `verify` menemukan perubahan, 2 galat, 3 hash sumber atau E01 tidak cocok.

## Pemulihan password (milik sendiri)

Hanya untuk file dan volume **milik Anda** yang passwordnya lupa. Pulih menolak berjalan sampai Anda menegaskannya, lewat prompt atau `--saya-pemilik`. Alat ini tidak membypass apa pun: tanpa password atau passphrase yang benar, data tetap terkunci.

```
# Arsip dan dokumen: ZIP, RAR5, PDF, Office (otomatis dikenali)
pulih sandi rahasia.zip -w wordlist.txt --rules leet
pulih sandi laporan.pdf --mask 'rapat?d?d?d?d'
pulih sandi dokumen.docx --coba tebakan1 --coba tebakan2

# Volume terenkripsi: coba passphrase yang Anda ingat, lalu buka dengan alat sistem
pulih sandi disk.img --passphrase          # LUKS, BitLocker, VeraCrypt/TrueCrypt

# Login Windows: dari hash NTLM yang Anda ekstrak dari SAM milik Anda
pulih sandi --ntlm 1a2b...  -w wordlist.txt

# Ekspor hash untuk cracking GPU di John the Ripper / Hashcat
pulih sandi rahasia.zip --john
```

Sumber kandidat: `--wordlist` (file), `--mask` (mis. `?d?d?l?l`, bisa diulang), `--rules leet`, `--coba` (password tertentu), `--passphrase` (prompt). `--output` mencatat yang ditemukan.

Format yang diverifikasi secara kriptografis asli di dalam Pulih: ZIP ZipCrypto & AES, RAR5, PDF (RC4 dan AES, R2–R6), Office 2007 Standard, LUKS1/LUKS2, dan NTLM. Office Agile (2010+), BitLocker, dan VeraCrypt diimplementasikan sesuai spesifikasi; untuk format yang lebih berat, ekspor hash dengan `--john` lalu jalankan John/Hashcat di GPU. Untuk volume yang terbuka, Pulih menunjukkan perintah mount yang sah (cryptsetup, dislocker, veracrypt), bukan mengubah volume.

## Hasil

```
kasus01/
  1_teruji/         keutuhan 99-100%, terbukti lewat checksum atau decoder
  2_belum_teruji/   terbaca, tetapi keutuhannya tidak dapat dibuktikan otomatis
  3_rusak/          gagal uji, terpotong, atau sebagian tertimpa
  manifest.csv      daftar hasil untuk Excel
  report.json       daftar lengkap, data kasus, hash sumber
  laporan.html      laporan yang bisa dibuka di browser, dengan thumbnail
  audit.log         catatan proses dengan waktu UTC
```

Di tiap folder, `terhapus/` memuat file dengan nama asli (diawali nomor inode) dan `carving/` memuat file yang dinamai menurut offset byte di sumber.

### Arti keutuhan

`keutuhan_persen` adalah bagian isi yang lolos uji. Kosong berarti tidak dapat dihitung. Kolom `bukti` menjelaskan kekuatan ujinya:

| Bukti | Format | Yang dibuktikan |
|---|---|---|
| `checksum` | PNG, ZIP, DOCX/XLSX/PPTX, EVTX | Isi cocok dengan checksum di dalam file |
| `decoder` | JPG, GIF, PDF, MP4/MOV, AVI, WMV | Seluruh isi terbaca tanpa satu pun galat. Perubahan beberapa byte masih bisa lolos |
| `struktur` | SQLite, DOC/XLS/PPT, BMP, WAV, WEBP, TIFF, hive | Kerangka file utuh, isinya tidak punya pendeteksi kerusakan. Masuk `2_belum_teruji` |
| `tidak ada` | Teks dan format lain | Tidak ada penguji |

Pulih tidak dapat mengembalikan data yang sudah tertimpa. File seperti itu masuk `3_rusak`, dan bagian yang kini milik file lain diisi nol.

JPG yang disambung dari fragmen selalu masuk `2_belum_teruji`, karena decoder sudah dipakai untuk memilih sambungannya. Periksa gambarnya.

### Penyambungan fragmen

PNG, ZIP/Office, dan JPG yang terputus dicoba disambung otomatis. Batas bawaannya jarak 32 MB, 15 detik per file, dan 15 menit total. `--deep` menaikkannya menjadi 1 GB, 3 menit, dan 8 jam. Bila filesystem sudah hilang, isi `--cluster` dengan ukuran cluster aslinya (misalnya `32K` pada SD card).

## Laporan HTML

Setiap pemulihan menulis `laporan.html` otomatis: ringkasan kasus, hash sumber, dan tabel semua hasil dengan thumbnail gambar, penanda tingkat keutuhan, pencarian, serta filter tingkat dan jenis. Laporan berdiri sendiri (thumbnail tertanam) sehingga bisa dibuka atau dikirim tanpa berkas lain. Buat ulang kapan saja dengan `pulih report <folder-hasil>`; lewati thumbnail dengan `--no-thumbnails`.

## Android (lewat ADB)

Pulih tidak membaca HP langsung (bukan block device yang bisa di-mount), jadi
ambil dulu image mentah salah satu partisinya (misalnya `userdata`) lewat ADB,
baru proses image itu seperti biasa:

```
tools/android_image.sh list                      # Linux/macOS
tools/android_image.ps1 list                      # Windows

tools/android_image.sh dump userdata out.img
pulih recover out.img -o hasil/
```

Syarat: HP **milik Anda sendiri**, sudah terbuka/bisa diakses, USB debugging
aktif, dan **sudah di-root** (`su`) - tanpa root, Android sendiri menolak
pembacaan mentah `/dev/block`, ini bukan batasan skrip. Skrip ini hanya
membaca (tidak root, tidak buka kunci, tidak mengubah apa pun di HP), dan
memverifikasi hash SHA-256 di kedua sisi supaya image yang disalin terbukti
utuh. microSD/kartu memori dari HP tidak perlu ADB sama sekali - tinggal colok
lewat card reader, akan terdeteksi otomatis di daftar perangkat GUI.

Filesystem partisi data Android biasanya ext4 (didukung penuh: undelete +
jurnal) atau F2FS (The Sleuth Kit tidak mem-parse F2FS, jadi undelete
berdasar metadata tidak tersedia - carving berbasis signature tetap jalan
karena bekerja langsung di level byte, tanpa bergantung pada filesystem).

## Dukungan

- **Sumber:** raw (`.dd`, `.img`), raw terpecah (`.001`, `.002`, ...), E01, block device Linux.
- **Filesystem:** FAT12/16/32, exFAT, NTFS, ext2/3/4. HFS+, APFS, dan lainnya dibaca sejauh The Sleuth Kit mendukung, tanpa pemeriksaan blok tertimpa dan belum diuji.
- **Pemulihan password:** ZIP, RAR5, PDF, Office, LUKS, BitLocker, VeraCrypt, NTLM (lihat bagian khusus di atas).
- **Format carving:** JPG, PNG, GIF, BMP, PDF, ZIP/DOCX/XLSX/PPTX/ODF/EPUB/APK, TIFF/DNG/NEF/CR2, MP4/MOV/3GP/M4A/HEIC, WMV/WMA, WAV/AVI/WEBP, SQLite, 7z, DOC/XLS/PPT/MSG, registry hive, EVTX.

## Batasan

- Jurnal ext4 berputar dan tertimpa pada sistem yang sibuk. File yang jejaknya sudah hilang hanya pulih lewat carving, tanpa nama.
- FAT menghapus daftar cluster, sehingga file FAT yang terfragmentasi bisa salah susun. Bila ada tabrakan, Pulih menambahkan versi berstatus `dugaan`.
- File teks polos tidak punya signature, jadi hanya pulih lewat undelete.
- Format selain PNG, ZIP/Office, dan JPG hanya tersambung bila pemisahnya file aktif atau blok indirect ext2/3. JPG hanya disambung dari dua bagian.
- Data di SSD yang sudah terkena TRIM umumnya tidak terbaca lagi.
- Hash sumber dihitung dua kali, jadi disk besar perlu waktu tambahan.
- Pembacaan langsung dari device fisik (`\\.\PhysicalDriveN`) di Windows sudah didukung lewat GUI (deteksi otomatis USB/HDD/SSD) maupun CLI; di macOS belum didukung, pakai image.
- Sektor rusak diisi nol dan dicatat, tetapi untuk disk yang sekarat gunakan ddrescue lebih dulu.
- Pulih belum divalidasi secara formal. Untuk perkara, bandingkan dengan alat lain dan ikuti prosedur validasi laboratorium Anda.

## Pengujian

```
pip install -e ".[ewf,dev]"
pytest
```

`python bench/bench.py 1 24` menjalankan uji buta pada image acak dan menghitung file yang salah dilabeli teruji.

Hasil versi ini:

| Uji | Hasil |
|---|---|
| Uji buta, 384 file: utuh | 136 dari 136 pulih identik |
| Uji buta: PNG dan DOCX terpecah dua | 78 dari 78 pulih identik |
| Uji buta: JPG terpecah dua | 22 dari 47 pulih identik, 1 sambungan salah |
| Uji buta: tertimpa | 123 file, tidak satu pun dilabeli teruji |
| DFTT #7, undelete NTFS | 9 dari 9 |
| DFTT #6, undelete FAT | 4 dari 6; dua file terfragmentasi tidak benar |
| DFTT #11, carving FAT | 13 dari 15; satu WAV kurang 1 byte, satu JPG memang dirusak di header |
| DFTT #12, carving ext2 | 10 dari 10 |

Sebagian uji memerlukan dosfstools, mtools, exfatprogs, e2fsprogs, dan ewf-tools; uji yang alatnya tidak ada akan dilewati.
