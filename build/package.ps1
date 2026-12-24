# Đóng gói SentinelLite: publish framework-dependent win-x64 → ZIP portable → installer Inno Setup (nếu có ISCC).
# Chạy từ thư mục gốc repo:  powershell -ExecutionPolicy Bypass -File build\package.ps1
# Không ký số. Ký số là bước phát hành riêng (xem docs/acceptance-report.md).
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$version = '1.0.0'
$publish = Join-Path $root 'artifacts\publish'
$dist = Join-Path $root 'artifacts'

if (Test-Path $publish) { Remove-Item -Recurse -Force $publish }
dotnet publish (Join-Path $root 'src\SentinelLite.App\SentinelLite.App.csproj') -c Release -r win-x64 --self-contained false -o $publish -nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet publish lỗi ($LASTEXITCODE)" }

$zip = Join-Path $dist "SentinelLite-$version-win-x64-portable.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path (Join-Path $publish '*') -DestinationPath $zip
Write-Host "Portable: $zip"

$iscc = (Get-Command iscc.exe -ErrorAction SilentlyContinue).Source
if (-not $iscc) {
    foreach ($c in @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe")) {
        if (Test-Path $c) { $iscc = $c; break }
    }
}

if ($iscc) {
    & $iscc (Join-Path $root 'installer\SentinelLite.iss')
    if ($LASTEXITCODE -ne 0) { throw "ISCC lỗi ($LASTEXITCODE)" }
    Write-Host "Installer: $(Join-Path $dist 'installer')"
} else {
    Write-Warning 'Không tìm thấy ISCC.exe (Inno Setup 6). Đã tạo bản publish + ZIP. Cài Inno Setup 6 rồi chạy: ISCC.exe installer\SentinelLite.iss'
}

Get-ChildItem $dist -File -Recurse -Include *.zip, *.exe | Where-Object { $_.DirectoryName -ne $publish } |
    ForEach-Object { '{0}  {1:N1} MB  SHA256={2}' -f $_.Name, ($_.Length / 1MB), (Get-FileHash $_.FullName -Algorithm SHA256).Hash }
