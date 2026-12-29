; Inno Setup script for Windows Security Monitoring & AI Threat Analysis SOC
; Requires Inno Setup 6+ (https://jrsoftware.org/isinfo.php)
; Build first: pyinstaller WindowsSecuritySOC.spec
; Then compile: iscc installer\WindowsSecuritySOC.iss
; Note: Personal .env secrets are intentionally NOT bundled; users configure .env.example after install.

#define MyAppName "Windows Security SOC"
#define MyAppVersion "1.2.0"
#define MyAppPublisher "SentinelSOC"
#define MyAppExeName "WindowsSecuritySOC.exe"

[Setup]
AppId={{9B7C51E2-8A4D-4F2C-B3E1-6D9407A120F8}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\WindowsSecuritySOC
DefaultGroupName={#MyAppName}
OutputDir=..\dist
OutputBaseFilename=Setup_WindowsSecuritySOC_{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Start Windows Security SOC automatically on Windows login"; GroupDescription: "Startup:"; Flags: unchecked

[Files]
Source: "..\dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\.env.example"; DestDir: "{commonappdata}\WindowsSecuritySOC"; DestName: ".env.example"; Flags: onlyifdoesntexist
Source: "install_service.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Data Folder"; Filename: "{commonappdata}\WindowsSecuritySOC"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon
Name: "{commonstartup}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: autostart

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
