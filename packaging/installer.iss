; Skrip Inno Setup untuk installer Pulih (Windows).
; Build:
;   1) Jalankan packaging/build.ps1 lebih dulu (hasil: dist/Pulih/Pulih.exe)
;   2) Buka file ini dengan Inno Setup Compiler (atau: ISCC.exe packaging\installer.iss)
;
; Unduh Inno Setup: https://jrsoftware.org/isinfo.php

#define MyAppName "Pulih"
#define MyAppVersion "0.4.0"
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
