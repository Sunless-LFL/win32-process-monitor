# End-to-end check, used by CI on Windows.
# Starts the monitor, then the harmless SumatraPDF.exe helper (tools/fake_pdf_reader.cpp),
# which starts "cmd.exe /c timeout". The monitor must report the SumatraPDF.exe -> cmd.exe
# pair on the console and in its JSON lines, with a resolved parent link and exact times.
param(
    [string]$BinDir = "build\Release",
    [ValidateSet("snapshot", "etw")][string]$Source = "snapshot"
)

$ErrorActionPreference = "Stop"
$dir = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$out = Join-Path $dir "monitor-demo-$Source.txt"
$jsonl = Join-Path $dir "monitor-demo-$Source.jsonl"
Remove-Item $out, $jsonl -ErrorAction SilentlyContinue

$monitor = Start-Process (Join-Path $BinDir "monitor.exe") -PassThru -WindowStyle Hidden `
    -ArgumentList @("--source", $Source, "--interval", "500", "--duration", "14", "--hash", "--signature", "--export", "`"$jsonl`"") `
    -RedirectStandardOutput $out
Start-Sleep -Seconds 4
$helper = Start-Process (Join-Path $BinDir "SumatraPDF.exe") -PassThru -WindowStyle Hidden
if (-not $monitor.WaitForExit(40000)) { Stop-Process -Id $monitor.Id -Force; throw "The monitor did not stop on its own." }
if (-not $helper.HasExited) { Stop-Process -Id $helper.Id -Force }

$lines = Get-Content $out | Where-Object { $_ -notmatch "^\[baseline\]" }
$lines | Write-Output
if (-not ($lines -match "\[ALERT\]\[HIGH\] PDF reader spawned suspicious child process")) {
    throw "The expected alert was not printed."
}

$records = Get-Content $jsonl | ForEach-Object { $_ | ConvertFrom-Json }
$session = $records[0]
if ($session.format -ne "sunless.watcher" -or $session.source -ne $Source) { throw "Unexpected session record." }
$alert = $records | Where-Object { $_.type -eq "alert" -and $_.rule -eq "reader_spawns_shell" } | Select-Object -First 1
if (-not $alert) { throw "No alert record in the JSON lines." }
$child = $records | Where-Object { $_.type -eq "process_start" -and $_.process_id -eq $alert.process_id }
$parent = $records | Where-Object { $_.type -eq "process_start" -and $_.process_id -eq $child.parent_id }
if ($child.name -ne "cmd.exe" -or $parent.name -ne "SumatraPDF.exe" -or $child.parent_link -ne "resolved") {
    throw "The alert does not resolve to SumatraPDF.exe -> cmd.exe."
}
if ($child.time_quality -ne "exact" -or $alert.ancestry[0] -ne "SumatraPDF.exe") { throw "Missing exact time or ancestry." }
if ($child.signature -ne "valid" -or $parent.signature -ne "unsigned") { throw "Unexpected signature results." }
$end = $records | Where-Object { $_.type -eq "process_end" -and $_.process_id -eq $child.process_id }
if (-not $end -or $end.time_quality -ne "exact") { throw "The cmd.exe exit was not recorded with an exact time." }
$stats = $records[-1]
if ($stats.type -ne "stats" -or $stats.queue_dropped -ne 0) { throw "Missing stats or dropped events." }
Write-Output ("Demo OK ({0}): SumatraPDF.exe -> cmd.exe, lifetime {1} ms, cpu {2} ms, peak working set {3:N1} MiB" -f `
    $Source, $end.lifetime_ms, $stats.cpu_ms, ($stats.peak_working_set_bytes / 1MB))
