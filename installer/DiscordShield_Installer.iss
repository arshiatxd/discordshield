#define MyAppName "Discord Shield"
#ifndef MyAppVersion
#define MyAppVersion "2.0.2"
#endif
#define MyAppPublisher "Discord Shield Contributors"
#define MyAppURL "https://github.com/arshiatxd/discordshield"
#define MyAppExeName "DiscordTunnel.exe"
#ifndef SourceDir
#define SourceDir "..\publish"
#endif

[Setup]
AppId={{5C849FA9-1E14-4B28-868C-BD9D0F32E2A8}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} v{#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} v{#MyAppVersion} Setup Wizard
VersionInfoCopyright=Copyright (C) 2026 {#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableDirPage=no
DisableProgramGroupPage=yes
DisableWelcomePage=no
OutputDir=..\releases
OutputBaseFilename=Discord Shield Setup
SetupIconFile=..\src\app.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} v{#MyAppVersion}
WizardImageFile=wizard_banner.bmp
WizardSmallImageFile=wizard_small.bmp
WizardImageStretch=yes
WizardSizePercent=105,105
Compression=lzma2/normal
SolidCompression=no
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
CloseApplicationsFilter=DiscordTunnel.exe,winws.exe,DiscordShieldEngine.exe,ciadpi.exe,xray.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
SetupWindowTitle=Setup - {#MyAppName} v{#MyAppVersion}
WelcomeLabel1=Welcome to the {#MyAppName} v{#MyAppVersion} Setup Wizard
WelcomeLabel2=This wizard will install {#MyAppName} v{#MyAppVersion} on your computer.%n%n{#MyAppName} provides a local DPI desynchronization engine and SOCKS5 routing for both the Discord desktop app and browser web client across restricted networks.%n%nClick Next to continue.
FinishedHeadingLabel=Completing the {#MyAppName} v{#MyAppVersion} Setup Wizard
FinishedLabelNoIcons=Setup has finished installing {#MyAppName} v{#MyAppVersion} on your computer. Your local DPI bypass engine is ready.
FinishedLabel=Setup has finished installing {#MyAppName} v{#MyAppVersion} on your computer. The application may be launched by selecting the installed shortcuts.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: checkedonce
Name: "startupicon"; Description: "Launch {#MyAppName} automatically on Windows startup"; GroupDescription: "System Integration:"; Flags: unchecked

[Files]
Source: "{#SourceDir}\DiscordTunnel.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\DiscordTunnel.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\DiscordTunnel.deps.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\DiscordTunnel.runtimeconfig.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\Uninstall Discord Shield.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\Core\winws.exe"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\cygwin1.dll"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\WinDivert.dll"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\WinDivert64.sys"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\discord-list.txt"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\ciadpi.exe"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\xray.exe"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\version.dll"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\drover.ini"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\drover-packet.bin"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\tls_clienthello_www_google_com.bin"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\quic_initial_www_google_com.bin"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\stun.bin"; DestDir: "{app}\Core"; Flags: ignoreversion
Source: "{#SourceDir}\Core\dtls_clienthello_w3_org.bin"; DestDir: "{app}\Core"; Flags: ignoreversion

[Registry]
Root: HKLM; Subkey: "Software\Classes\Applications\{#MyAppExeName}"; ValueType: string; ValueName: "FriendlyAppName"; ValueData: "{#MyAppName}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\Applications\{#MyAppExeName}\shell\open\command"; ValueType: string; ValueData: """{app}\{#MyAppExeName}"" ""%1"""
Root: HKLM; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".json"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".txt"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".yaml"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".yml"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".conf"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".sub"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".uri"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".npvt"; ValueData: ""

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{app}\Uninstall Discord Shield.exe"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon
Name: "{commonstartup}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: startupicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\{#MyAppExeName}"; Flags: nowait; Check: WizardSilent

[UninstallRun]
Filename: "{app}\Uninstall Discord Shield.exe"; Parameters: "--cleanup"; Flags: runhidden; RunOnceId: "DiscordShieldCleanup"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\Core"
Type: filesandordirs; Name: "{app}"
