# Membuat Pulih.exe (installer Windows)

Pulih dikembangkan di lingkungan Linux, tetapi dependensi intinya
(`pytsk3`, `pycryptodome`, `cryptography`, `simplejpeg`, `av`, `argon2-cffi`)
berisi ekstensi native yang harus dikompilasi khusus untuk Windows. Karena
itu file `.exe` tidak bisa dihasilkan dari sandbox Linux ini — proses build
harus benar-benar jalan di Windows. Folder ini menyiapkan semuanya supaya
proses itu tinggal dijalankan, dengan dua cara:

## Cara 1 - Build sekali jalan di komputer Windows Anda

Syarat: Windows 10/11 64-bit, [Python 3.11/3.12](https://python.org) (bukan
dari Microsoft Store), dan (opsional, untuk membuat installer-nya, bukan
cuma exe-nya) [Inno Setup](https://jrsoftware.org/isinfo.php).

```powershell
git clone <repo-anda>   # atau salin folder pulih-0.4.0 apa adanya
cd pulih
powershell -ExecutionPolicy Bypass -File packaging\build.ps1
```

Hasil:
- `dist\Pulih\Pulih.exe` - aplikasi GUI siap pakai (folder `dist\Pulih`
  harus tetap utuh, berisi semua DLL yang dibutuhkan).
- `dist-installer\Pulih-Setup-0.4.0.exe` - installer satu-file untuk
  dibagikan/dipasang di komputer lain (kalau Inno Setup terpasang).

Jika `pip install .[gui]` gagal membangun `pytsk3`/`pycryptodome` dari
source, pasang dulu "Desktop development with C++" dari Visual Studio
Build Tools, lalu ulangi.

## Cara 2 - Build otomatis lewat GitHub Actions (disarankan jika punya repo)

File `.github/workflows/build-windows.yml` sudah disiapkan: begitu kode ini
ada di sebuah repository GitHub, workflow itu akan membangun `Pulih.exe` dan
installer-nya di mesin `windows-latest` milik GitHub setiap kali Anda push
tag versi (`v0.4.0`, dst.) atau menjalankannya manual lewat tab "Actions".
Hasilnya bisa diunduh dari halaman run tersebut (artifact
`pulih-windows-installer`) tanpa Anda perlu komputer Windows sama sekali.
Ini cara paling andal untuk mendapat exe yang benar-benar teruji, karena
dibangun di lingkungan Windows asli, bukan cross-compile.

Untuk memakainya: buat repo GitHub baru, push folder ini ke sana, lalu beri
tag (`git tag v0.4.0 && git push --tags`) atau jalankan workflow-nya manual.

## Prasyarat di komputer pengguna

Pulih (lewat pywebview) menampilkan antarmukanya memakai **Microsoft Edge
WebView2 Runtime** - komponen native dari Microsoft, bukan Chrome/Edge itu
sendiri. Ini biasanya sudah bawaan di Windows 11 dan ter-update otomatis
lewat Edge di kebanyakan Windows 10, tapi bisa saja tidak ada di instalasi
Windows yang baru/dibersihkan (misalnya Windows 10 LTSC/Server inti). Kalau
tidak ada, Pulih akan menampilkan pesan galat yang jelas saat dijalankan
(bukan diam-diam gagal), dan installer-nya juga memberi peringatan serupa
di akhir pemasangan jika runtime ini tidak terdeteksi. Unduh gratis di:
https://developer.microsoft.com/microsoft-edge/webview2/

## Catatan

- Build pakai mode PyInstaller "onedir" (folder), bukan "onefile" tunggal -
  ini sengaja, karena ekstensi native (pytsk3, dll.) lebih stabil dalam
  bentuk folder daripada dibongkar-pasang dari satu exe setiap start.
- Aplikasi tidak memerlukan koneksi internet untuk berjalan.
- Ikon aplikasi: taruh file `packaging\pulih.ico` (ukuran apa saja, format
  .ico) jika ingin ikon kustom; jika tidak ada, PyInstaller pakai ikon
  bawaan.
