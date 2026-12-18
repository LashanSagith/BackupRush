[Setup]
AppName=BackupRush
AppVersion=1.0.0
AppPublisher=BackupRush
DefaultDirName={autopf}\BackupRush
DefaultGroupName=BackupRush
OutputBaseFilename=BackupRush-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\BackupRush.exe
ArchitecturesInstallIn64BitMode=x64compatible

[Files]
Source: "..\dist\BackupRush.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\BackupRush"; Filename: "{app}\BackupRush.exe"
Name: "{autodesktop}\BackupRush"; Filename: "{app}\BackupRush.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{app}\BackupRush.exe"; Description: "Launch BackupRush"; Flags: nowait postinstall skipifsilent
