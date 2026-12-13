# Reproducible demonstration of the PDF rule.
# Starts the monitor in watch mode, then runs the harmless SumatraPDF.exe helper
# (tools/fake_pdf_reader.cpp), which starts "cmd.exe /c timeout". The monitor
# should print an [ALERT][HIGH] for the SumatraPDF.exe -> cmd.exe pair.
param([string]$BinDir = "build\Release")

$ErrorActionPreference = "Stop"
$out = Join-Path $env:TEMP "process-monitor-demo.txt"
Remove-Item $out -ErrorAction SilentlyContinue

$monitor = Start-Process (Join-Path $BinDir "ProcessMonitor.exe") -ArgumentList "--watch" -RedirectStandardOutput $out -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3
$helper = Start-Process (Join-Path $BinDir "SumatraPDF.exe") -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 8
Stop-Process -Id $monitor.Id -Force
if (-not $helper.HasExited) { Stop-Process -Id $helper.Id -Force }

$text = Get-Content $out -Raw
Write-Output $text
if ($text -notmatch "\[ALERT\]\[HIGH\] PDF reader spawned suspicious child process") {
    throw "The expected alert was not raised."
}
Write-Output "Demo OK: the SumatraPDF.exe -> cmd.exe alert was raised."
