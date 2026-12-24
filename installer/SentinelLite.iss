; SentinelLite – Inno Setup 6 script (UTF-8 có BOM).
; Build:  dotnet publish src\SentinelLite.App\SentinelLite.App.csproj -c Release -r win-x64 --self-contained false -o artifacts\publish
;         "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\SentinelLite.iss
; Hoặc chạy build\package.ps1 (tự gọi ISCC nếu có).
; Bản framework-dependent: máy đích cần .NET 10 Desktop Runtime x64 – installer kiểm tra và hướng dẫn.
; Installer KHÔNG được ký số. Ký số (code signing) là bước phát hành riêng với chứng thư hợp lệ.

#define AppName "SentinelLite"
#define AppVersion "1.0.0"
#define AppExe "SentinelLite.App.exe"
#define PublishDir "..\artifacts\publish"

[Setup]
AppId={{9D52558F-D25F-46F8-91E0-D229F2A9C784}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=SentinelLite
AppPublisherURL=https://github.com/canona/SentinelLite
AppSupportURL=https://github.com/canona/SentinelLite/issues
AppUpdatesURL=https://github.com/canona/SentinelLite/releases
LicenseFile=..\LICENSE
SetupIconFile=..\src\SentinelLite.App\Assets\app.ico
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
OutputDir=..\artifacts\installer
OutputBaseFilename=SentinelLite-{#AppVersion}-win-x64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 22H2 (build 19045) trở lên. App tự từ chối Windows Server khi chạy.
MinVersion=10.0.19045
; Cần quyền quản trị để cài vào Program Files và để gỡ sạch rule tường lửa / khóa HKLM do app tạo.
PrivilegesRequired=admin
UninstallDisplayIcon={app}\{#AppExe}
CloseApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Tạo biểu tượng trên Desktop"; Flags: unchecked

[Run]
; Không tự khởi động cùng Windows (non-goal v1) – chỉ cho phép mở ngay sau khi cài.
Filename: "{app}\{#AppExe}"; Description: "Mở SentinelLite"; Flags: nowait postinstall skipifsilent unchecked

[UninstallRun]
; Gỡ rule tường lửa do app tạo (tiền tố SentinelLite-). Không có rule thì netsh trả lỗi – bỏ qua.
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""SentinelLite-BlockRDP-External"""; Flags: runhidden; RunOnceId: "DelFwRdp"

[Registry]
; Sổ nonce của elevator + bản sao lưu hardening đáng tin cậy (HKLM\SOFTWARE\SentinelLite). Không tạo khi cài, xóa khi gỡ.
Root: HKLM64; Subkey: "SOFTWARE\SentinelLite"; Flags: uninsdeletekey dontcreatekey

[Code]
const
  RuntimeUrl = 'https://dotnet.microsoft.com/download/dotnet/10.0';

function HasDesktopRuntime10(): Boolean;
var
  FindRec: TFindRec;
begin
  Result := FindFirst(ExpandConstant('{commonpf64}\dotnet\shared\Microsoft.WindowsDesktop.App\10.*'), FindRec);
  if Result then
    FindClose(FindRec);
end;

function InitializeSetup(): Boolean;
var
  ErrorCode: Integer;
begin
  Result := True;
  if not HasDesktopRuntime10() then
  begin
    // Cài im lặng (/VERYSILENT /SUPPRESSMSGBOXES) không ai trả lời hộp thoại: mặc định No = tiếp tục cài.
    if SuppressibleMsgBox('SentinelLite cần .NET 10 Desktop Runtime (x64) nhưng máy này chưa có.' + #13#10#13#10 +
              'Bấm Yes để mở trang tải chính thức của Microsoft (' + RuntimeUrl + '), cài "Desktop Runtime x64" rồi chạy lại trình cài đặt này.' + #13#10 +
              'Bấm No để vẫn tiếp tục cài (ứng dụng sẽ không chạy cho tới khi có runtime).',
              mbConfirmation, MB_YESNO, IDNO) = IDYES then
    begin
      ShellExec('open', RuntimeUrl, '', '', SW_SHOWNORMAL, ewNoWait, ErrorCode);
      Result := False;
    end;
  end;
end;

function InitializeUninstall(): Boolean;
begin
  // Gỡ im lặng: không hiện hộp thoại (nếu không trình gỡ sẽ treo chờ trả lời).
  Result := UninstallSilent or (MsgBox('Gỡ SentinelLite sẽ xóa rule tường lửa "SentinelLite-BlockRDP-External" và khóa HKLM\SOFTWARE\SentinelLite (gồm bản sao lưu cấu hình).' + #13#10 +
                   'Các thay đổi đã áp dụng như tắt SMBv1 hay bật UAC sẽ được GIỮ NGUYÊN; nếu muốn khôi phục, hãy bấm Hoàn tác trong Cài đặt trước khi gỡ.' + #13#10 +
                   'Dữ liệu trong %LocalAppData%\SentinelLite (CSDL, log, báo cáo) không bị xóa.' + #13#10#13#10 + 'Tiếp tục gỡ?',
                   mbConfirmation, MB_YESNO) = IDYES);
end;
