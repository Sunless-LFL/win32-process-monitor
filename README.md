# Win32 Process Monitor

[![Verification](https://github.com/Sunless-LFL/win32-process-monitor./actions/workflows/verify.yml/badge.svg)](https://github.com/Sunless-LFL/win32-process-monitor./actions/workflows/verify.yml)

**C++17 · raw Win32 API · experimental**

A process monitor that compares Tool Help snapshots every two seconds and evaluates each new process against a parent/child rule. The rule flags a common malicious-document pattern: **a PDF reader starting a shell or script host** (for example `AcroRd32.exe → powershell.exe`).

It is a study of Windows process telemetry. It is not an EDR.

```mermaid
flowchart TD
  A["CreateToolhelp32Snapshot (every 2 s)"] --> B{Snapshot complete?}
  B -- no --> C[Keep the previous baseline]
  B -- yes --> D["New PID, or same PID with a new image name"]
  D --> E[Resolve the parent within the same snapshot]
  E --> F["OpenProcess · QueryFullProcessImageNameW"]
  F --> G["RuleEngine::Evaluate"]
  G -- "PDF reader → shell" --> H["[ALERT][HIGH]"]
```

| File | Role |
| --- | --- |
| `GetProcess.cpp` | Takes a complete snapshot (`PROCESSENTRY32W` keyed by PID) |
| `ProcessesMonitor.cpp` | Compares snapshots, resolves parent and image path, prints `[baseline]` / `[new]` lines |
| `RuleEngine.h/.cpp` | Portable, case-insensitive parent/child rule; no Windows headers |
| `test_rules.cpp` | Rule tests with synthetic events |
| `tools/fake_pdf_reader.cpp` | Harmless helper built as `SumatraPDF.exe`; it only starts `cmd.exe /c timeout` |
| `tools/demo.ps1` | Runs the monitor and the helper, and fails unless the alert appears |

**Rule.** Parents: `AcroRd32.exe`, `Acrobat.exe`, `SumatraPDF.exe`, `FoxitPDFReader.exe`, `FoxitReader.exe`, `msedge.exe`, `chrome.exe`. Children: `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`.

## Build and test

Windows with Visual Studio (Desktop development with C++) and CMake 3.16+. The repository name ends with a period, so give the clone an explicit folder name:

```powershell
git clone https://github.com/Sunless-LFL/win32-process-monitor..git process-monitor
cd process-monitor
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
build\Release\monitor.exe          # baseline, then watch; --once stops after the baseline
```

The rule engine has no Windows dependency, so its tests also run on Linux:

```sh
g++ -std=c++17 -Wall -Wextra -Werror RuleEngine.cpp test_rules.cpp -o rules && ./rules
```

## Verification

[CI](.github/workflows/verify.yml) runs on every pull request:

- **Ubuntu:** rule tests with `-Werror`, then a MinGW cross-compile of every Windows target.
- **Windows:** MSVC build, `ctest`, then `tools/demo.ps1`. This starts the real monitor, launches the harmless helper and requires the `SumatraPDF.exe → cmd.exe` alert in the monitor's output.

Monitor output from [a CI run](https://github.com/Sunless-LFL/win32-process-monitor./actions/runs/49174633735) on `windows-latest`, unedited:

```text
[new] 5516 SumatraPDF.exe parent=8244 threads=4 base=6 priority=16384 path=D:\a\_temp\src\build\Release\SumatraPDF.exe
[new] 9152 cmd.exe parent=5516 threads=2 base=6 priority=16384 path=C:\Windows\System32\cmd.exe
[ALERT][HIGH] PDF reader spawned suspicious child process
  Parent: SumatraPDF.exe
  Child : cmd.exe
```

> **Microsoft Defender** blocked locally built, unsigned MinGW binaries during development, including the rule test. Keep protection on and do not add exclusions; the CI runners provide the execution evidence. Do not distribute binaries until the detection is understood. See [RELEASE.md](RELEASE.md).

## Limitations

- **Polling, not events.** A process that starts and exits within two seconds is never seen. Real-time coverage needs ETW (`Microsoft-Windows-Kernel-Process`).
- **Parent names come from the same snapshot.** If the parent has exited, the rule cannot match; Windows reuses PIDs, so a parent ID can point to an unrelated process.
- **Names only.** A renamed binary is not recognised; command lines, signatures and hashes are not inspected. Browser parents are ambiguous: a match does not prove a PDF was opened.
- Image paths need elevation for protected processes, and console output can include private paths.

## Roadmap

1. ETW process-start events instead of polling.
2. Command lines and signature checks.
3. Rules loaded from a file; alerts written as JSON lines.

## Provenance

The original snapshot and polling work shares code with [XelVision](https://github.com/Sunless-LFL/XelVision), a fork of a collaborative project. This version replaces the polling loop and connects the rule engine. Confirm upstream rights before redistributing historical code.
