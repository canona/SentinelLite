# Thử bộ cài: cài im lặng → kiểm tra file, lối tắt, mục gỡ cài đặt → gỡ im lặng → kiểm tra đã sạch.
# CHỈ chạy trên máy ảo dùng một lần (GitHub Actions). Script tự từ chối nếu không ở trong Actions,
# vì nó cài/gỡ phần mềm thật và cần quyền quản trị.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Script này chỉ chạy trên máy ảo GitHub Actions.' }

$root = Split-Path -Parent $PSScriptRoot
$setup = Get-Item (Join-Path $root 'artifacts\installer\SentinelLite-*-setup.exe')
$app = Join-Path $env:ProgramFiles 'SentinelLite'
$link = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\SentinelLite\SentinelLite.lnk'

function Invoke-Setup([string]$file, [string[]]$arguments) {
    $p = Start-Process $file -ArgumentList $arguments -PassThru
    if (-not $p.WaitForExit(120000)) { $p.Kill(); throw "$file không kết thúc sau 120 giây (có thể đang chờ hộp thoại)" }
    if ($p.ExitCode -ne 0) { throw "$file trả mã $($p.ExitCode)" }
}

function Get-UninstallEntry {
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like 'SentinelLite*' }
}

Invoke-Setup $setup.FullName @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')
foreach ($f in @("$app\SentinelLite.App.exe", "$app\catalog\product-catalog.json", "$app\LICENSE.txt", "$app\THIRD-PARTY-NOTICES.txt", $link)) {
    if (-not (Test-Path $f)) { throw "Thiếu sau khi cài: $f" }
}
$entry = Get-UninstallEntry
if (-not $entry) { throw 'Không có mục gỡ cài đặt' }
Write-Host "Đã cài: $($entry.DisplayName) $($entry.DisplayVersion), exe $((Get-Item "$app\SentinelLite.App.exe").VersionInfo.ProductVersion)"

Invoke-Setup "$app\unins000.exe" @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')
# Trình gỡ của Inno Setup tự chép sang thư mục tạm rồi xóa file, có thể chậm hơn tiến trình đầu vài giây.
for ($i = 0; $i -lt 30 -and ((Test-Path $app) -or (Get-UninstallEntry)); $i++) { Start-Sleep -Milliseconds 500 }
if (Test-Path "$app\SentinelLite.App.exe") { throw 'Còn file chương trình sau khi gỡ' }
if (Test-Path $link) { throw 'Còn lối tắt sau khi gỡ' }
if (Get-UninstallEntry) { throw 'Còn mục gỡ cài đặt sau khi gỡ' }
Write-Host 'Gỡ sạch.'
