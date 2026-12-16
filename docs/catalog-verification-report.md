# Báo cáo kiểm chứng product-catalog.json

- Thời điểm chạy: 2026-12-16 13:28 (giờ máy build)
- Lệnh: `dotnet run tools/VerifyCatalog.cs` (catalog 2026.12.16)
- CPE: NVD CPE API 2.0 `cpes/2.0?cpeMatchString=<cpe>` phải có kết quả, và (còn mục không deprecated hoặc NVD CVE API `cves/2.0?virtualMatchString=<cpe>` có CVE tham chiếu).
- Winget: `winget show --id <id> --exact --accept-source-agreements --disable-interactivity` – đạt khi mã thoát 0.
- URL: HTTPS GET theo redirect – đạt khi mã HTTP < 400 và đích cuối vẫn HTTPS.
- Trường không đạt bị giữ `verified: false`: CPE chưa kiểm chứng → tối đa Probable; Winget chưa kiểm chứng → không có nút Vá ngay; URL chưa kiểm chứng → không có nút mở trang tải.

| Sản phẩm | CPE | Winget | URL | Trạng thái |
|---|---|---|---|---|
| google-chrome | ✅ `cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*` | ✅ `Google.Chrome` | ✅ `https://www.google.com/chrome/` | **verified** |
| microsoft-edge | ✅ `cpe:2.3:a:microsoft:edge_chromium:*:*:*:*:*:*:*:*` | ✅ `Microsoft.Edge` | ✅ `https://www.microsoft.com/edge` | **verified** |
| mozilla-firefox | ✅ `cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*` | ✅ `Mozilla.Firefox` | ✅ `https://www.mozilla.org/firefox/` | **verified** |
| mozilla-firefox-esr | ✅ `cpe:2.3:a:mozilla:firefox_esr:*:*:*:*:*:*:*:*` | ✅ `Mozilla.Firefox.ESR` | ✅ `https://www.mozilla.org/firefox/enterprise/` | **verified** |
| 7zip | ✅ `cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*` | ✅ `7zip.7zip` | ✅ `https://www.7-zip.org/` | **verified** |
| winrar | ✅ `cpe:2.3:a:rarlab:winrar:*:*:*:*:*:*:*:*` | ✅ `RARLab.WinRAR` | ✅ `https://www.win-rar.com/download.html` | **verified** |
| vlc | ✅ `cpe:2.3:a:videolan:vlc_media_player:*:*:*:*:*:*:*:*` | ✅ `VideoLAN.VLC` | ✅ `https://www.videolan.org/vlc/` | **verified** |
| zoom | ✅ `cpe:2.3:a:zoom:meetings:*:*:*:*:*:*:*:*` | ✅ `Zoom.Zoom` | ✅ `https://zoom.us/download` | **verified** |
| microsoft-teams-classic | ✅ `cpe:2.3:a:microsoft:teams:*:*:*:*:*:*:*:*` | ✅ `Microsoft.Teams.Classic` | ✅ `https://www.microsoft.com/microsoft-teams/download-app` | **verified** |
| microsoft-office | ✅ `cpe:2.3:a:microsoft:365_apps:*:*:*:*:*:*:*:*` | — | ✅ `https://www.office.com/` | **verified** |
| adobe-acrobat-reader | ✅ `cpe:2.3:a:adobe:acrobat_reader_dc:*:*:*:*:*:*:*:*` | ✅ `Adobe.Acrobat.Reader.64-bit` | ✅ `https://get.adobe.com/reader/` | **verified** |
| adobe-acrobat | ✅ `cpe:2.3:a:adobe:acrobat_dc:*:*:*:*:*:*:*:*` | — | ❌ `https://www.adobe.com/acrobat.html` | **partial** |
| oracle-java | ✅ `cpe:2.3:a:oracle:jre:*:*:*:*:*:*:*:*` | ✅ `Oracle.JavaRuntimeEnvironment` | ✅ `https://www.java.com/download/` | **verified** |
| python | ✅ `cpe:2.3:a:python:python:*:*:*:*:*:*:*:*` | ✅ `Python.Python.3.10`, `Python.Python.3.11`, `Python.Python.3.12`, `Python.Python.3.13`, `Python.Python.3.14` | ✅ `https://www.python.org/downloads/windows/` | **verified** |
| nodejs | ✅ `cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*` | ✅ `OpenJS.NodeJS.LTS` | ✅ `https://nodejs.org/en/download` | **verified** |
| git | ✅ `cpe:2.3:a:git-scm:git:*:*:*:*:*:*:*:*` | ✅ `Git.Git` | ✅ `https://git-scm.com/download/win` | **verified** |
| vscode | ✅ `cpe:2.3:a:microsoft:visual_studio_code:*:*:*:*:*:*:*:*` | ✅ `Microsoft.VisualStudioCode` | ✅ `https://code.visualstudio.com/Download` | **verified** |
| notepad-plus-plus | ✅ `cpe:2.3:a:notepad-plus-plus:notepad\+\+:*:*:*:*:*:*:*:*` | ✅ `Notepad++.Notepad++` | ✅ `https://notepad-plus-plus.org/downloads/` | **verified** |
| putty | ✅ `cpe:2.3:a:putty:putty:*:*:*:*:*:*:*:*` | ✅ `PuTTY.PuTTY` | ✅ `https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html` | **verified** |
| winscp | ✅ `cpe:2.3:a:winscp:winscp:*:*:*:*:*:*:*:*` | ✅ `WinSCP.WinSCP` | ✅ `https://winscp.net/eng/download.php` | **verified** |
| filezilla | ✅ `cpe:2.3:a:filezilla-project:filezilla_client:*:*:*:*:*:*:*:*` | — | ✅ `https://filezilla-project.org/download.php?type=client` | **verified** |
| anydesk | ✅ `cpe:2.3:a:anydesk:anydesk:*:*:*:*:*:*:*:*` | ✅ `AnyDesk.AnyDesk` | ❌ `https://anydesk.com/download` | **partial** |
| teamviewer | ✅ `cpe:2.3:a:teamviewer:teamviewer:*:*:*:*:*:*:*:*` | ✅ `TeamViewer.TeamViewer` | ✅ `https://www.teamviewer.com/download/` | **verified** |
| ultraviewer | — | ✅ `DucFabulous.UltraViewer` | ✅ `https://www.ultraviewer.net/vi/download.html` | **verified** |
| k-lite-codec-pack | — | ✅ `CodecGuide.K-LiteCodecPack.Standard` | ✅ `https://codecguide.com/download_kl.htm` | **verified** |
| obs-studio | — | ✅ `OBSProject.OBSStudio` | ✅ `https://obsproject.com/download` | **verified** |
| telegram-desktop | ✅ `cpe:2.3:a:telegram:telegram_desktop:*:*:*:*:*:*:*:*` | ✅ `Telegram.TelegramDesktop` | ✅ `https://desktop.telegram.org/` | **verified** |
| zalo-pc | — | ✅ `VNGCorp.Zalo` | ✅ `https://zalo.me/pc` | **verified** |
| foxit-pdf-reader | ✅ `cpe:2.3:a:foxit:pdf_reader:*:*:*:*:*:*:*:*` | ✅ `Foxit.FoxitReader` | ✅ `https://www.foxit.com/pdf-reader/` | **verified** |
| libreoffice | ✅ `cpe:2.3:a:libreoffice:libreoffice:*:*:*:*:*:*:*:*` | ✅ `TheDocumentFoundation.LibreOffice` | ✅ `https://www.libreoffice.org/download/download-libreoffice/` | **verified** |
| openvpn | ✅ `cpe:2.3:a:openvpn:openvpn:*:*:*:*:*:*:*:*` | ✅ `OpenVPNTechnologies.OpenVPN` | ✅ `https://openvpn.net/community-downloads/` | **verified** |
| wireshark | ✅ `cpe:2.3:a:wireshark:wireshark:*:*:*:*:*:*:*:*` | ✅ `WiresharkFoundation.Wireshark` | ✅ `https://www.wireshark.org/download.html` | **verified** |

This product uses the NVD API but is not endorsed or certified by the NVD.
