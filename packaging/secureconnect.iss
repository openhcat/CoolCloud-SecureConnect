; CoolCloud SecureConnect — Inno Setup 6
; Build the binary first: cargo build --release
; Then run: iscc packaging\secureconnect.iss

#define MyAppName "CoolCloud SecureConnect"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "CoolCloud"
#define MyAppURL "https://coolcloud.odoo.com/"
#define MyAppExeName "secureconnect.exe"

[Setup]
AppId={{8F1D0B6E-2A1E-4D1B-9C3A-1A2B3C4D5E6F}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\CoolCloud\SecureConnect
DefaultGroupName=CoolCloud
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=CoolCloud-SecureConnect-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExeName}

[Files]
Source: "..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\CoolCloud SecureConnect"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\CoolCloud SecureConnect"; Filename: "{app}\{#MyAppExeName}"

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "setup"; Description: "Enroll this computer now"; Flags: postinstall skipifsilent
