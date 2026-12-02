#define AppName "PortManager"
#define AppVersion "1.0.0"

[Setup]
AppId={{986FB4FA-9671-4CC0-9112-266C4CAC70BC}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Taxperia
AppPublisherURL=https://github.com/Taxperia/portmanager
DefaultDirName={autopf}\{#AppName}
UsePreviousAppDir=no
DisableDirPage=yes
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
PrivilegesRequired=admin
UninstallDisplayIcon={app}\PortManager.exe
OutputDir=output
OutputBaseFilename=PortManager-{#AppVersion}-windows-x64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\dist\PortManager\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{commonprograms}\{#AppName}"; Filename: "{app}\PortManager.exe"; WorkingDir: "{app}"
