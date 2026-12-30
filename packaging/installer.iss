; Skrip Inno Setup untuk installer Pulih (Windows).
; Build:
;   1) Jalankan packaging/build.ps1 lebih dulu (hasil: dist/Pulih/Pulih.exe)
;   2) Buka file ini dengan Inno Setup Compiler (atau: ISCC.exe packaging\installer.iss)
;
; Unduh Inno Setup: https://jrsoftware.org/isinfo.php

#define MyAppName "Pulih"
#define MyAppVersion "0.4.1"
#define MyAppPublisher "Pulih"
#define MyAppExeName "Pulih.exe"

[Setup]
AppId={{B6C9B6B0-6E1E-4B0E-9B0D-5E7E6B2F9A10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=..\dist-installer
OutputBaseFilename=Pulih-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Buat ikon di desktop"; GroupDescription: "Pintasan tambahan:"; Flags: unchecked

[Files]
; Seluruh folder hasil PyInstaller onedir (lebih stabil utk ekstensi native
; daripada mode --onefile) disalin apa adanya.
Source: "..\dist\Pulih\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Jalankan {#MyAppName} sekarang"; Flags: nowait postinstall skipifsilent

[Code]
// Pulih (lewat pywebview) memakai mesin tampilan Microsoft Edge WebView2.
// DLL managed-nya sudah ikut terpasang di atas, tapi WebView2 Runtime (komponen
// native evergreen dari Microsoft) harus sudah ada di sistem - ini biasanya
// bawaan Windows 11 dan ter-update lewat Edge di Windows 10, tapi tidak selalu
// ada di instalasi yang baru/dibersihkan (mis. Windows 10 LTSC). Kita hanya
// memeriksa dan memberi tahu, tidak memasang apa pun secara diam-diam, supaya
// pengguna tahu persis apa yang terjadi di komputernya.
function WebView2RuntimeInstalled(): Boolean;
var
  Ver: String;
begin
  Result :=
    RegQueryStringValue(HKLM64, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver)
    or RegQueryStringValue(HKLM64, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver)
    or RegQueryStringValue(HKCU, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver);
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpReady) and not WebView2RuntimeInstalled() then
  begin
    MsgBox('Microsoft Edge WebView2 Runtime belum terdeteksi di komputer ini.' + #13#10 + #13#10 +
      'Pulih memakainya untuk menampilkan antarmuka. Biasanya sudah tersedia bawaan ' +
      'di Windows 11/Windows 10 terbaru, tapi jika tidak, unduh dulu (gratis, dari Microsoft) ' +
      'di: https://developer.microsoft.com/microsoft-edge/webview2/' + #13#10 + #13#10 +
      'Pemasangan Pulih akan tetap dilanjutkan; pesan ini hanya pengingat.',
      mbInformation, MB_OK);
  end;
end;
