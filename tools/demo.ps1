# End-to-end check of the PDF rule, used by CI on Windows.
# Starts the monitor, then the harmless SumatraPDF.exe helper (tools/fake_pdf_reader.cpp),
# which starts "cmd.exe /c timeout". The monitor must report the SumatraPDF.exe -> cmd.exe pair.
param([string]$BinDir = "build\Release")

$ErrorActionPreference = "Stop"
$out = Join-Path $env:RUNNER_TEMP "monitor-demo.txt"
if (-not $env:RUNNER_TEMP) { $out = Join-Path $env:TEMP "monitor-demo.txt" }
Remove-Item $out -ErrorAction SilentlyContinue

$monitor = Start-Process (Join-Path $BinDir "monitor.exe") -RedirectStandardOutput $out -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3
$helper = Start-Process (Join-Path $BinDir "SumatraPDF.exe") -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 8
Stop-Process -Id $monitor.Id -Force
if (-not $helper.HasExited) { Stop-Process -Id $helper.Id -Force }

$lines = Get-Content $out | Where-Object { $_ -notmatch "^\[baseline\]" }
$lines | Write-Output
if (-not ($lines -match "\[ALERT\]\[HIGH\] PDF reader spawned suspicious child process")) {
    throw "The expected alert was not raised."
}
Write-Output "Demo OK: SumatraPDF.exe -> cmd.exe raised the alert."
