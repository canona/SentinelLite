# Đo Private Working Set của SentinelLite (bộ đếm "Working Set - Private" như Task Manager) mỗi giây.
# Dùng Win32_PerfRawData (Win32_PerfFormattedData có thể trả giá trị cũ). Phải đóng mọi phiên SentinelLite trước (single-instance).
# Ví dụ: powershell -ExecutionPolicy Bypass -File build\measure-memory.ps1 -Exe artifacts\publish\SentinelLite.App.exe -Seconds 180
param(
    [Parameter(Mandatory)] [string]$Exe,
    [int]$Seconds = 180,
    [string]$OutCsv = 'artifacts\memory.csv'
)
$ErrorActionPreference = 'Stop'
if (Get-Process -Name SentinelLite.App -ErrorAction SilentlyContinue) { throw 'SentinelLite đang chạy – hãy đóng trước khi đo.' }
$p = Start-Process -FilePath $Exe -PassThru
$rows = New-Object System.Collections.Generic.List[object]
$sw = [Diagnostics.Stopwatch]::StartNew()
while ($sw.Elapsed.TotalSeconds -lt $Seconds -and -not $p.HasExited) {
    $c = Get-CimInstance Win32_PerfRawData_PerfProc_Process -Filter "IDProcess=$($p.Id)" -ErrorAction SilentlyContinue
    if ($c) {
        $rows.Add([pscustomobject]@{ t = [math]::Round($sw.Elapsed.TotalSeconds, 1); privateWsMB = [math]::Round($c.WorkingSetPrivate / 1MB, 1); wsMB = [math]::Round($c.WorkingSet / 1MB, 1) })
    }
    Start-Sleep -Milliseconds 1000
}
New-Item -ItemType Directory -Force (Split-Path $OutCsv) | Out-Null
$rows | Export-Csv -NoTypeInformation -Path $OutCsv
$peak = ($rows | Measure-Object privateWsMB -Maximum).Maximum
$last = ($rows | Select-Object -Last 10 | Measure-Object privateWsMB -Average).Average
'Mẫu: {0}; đỉnh Private WS: {1} MB; trung bình 10 giây cuối: {2:N1} MB; CSV: {3}' -f $rows.Count, $peak, $last, $OutCsv
'Đối chiếu log (%LocalAppData%\SentinelLite\Logs) để biết lúc nào quét/đồng bộ xong. App vẫn mở – hãy tự đóng.'
