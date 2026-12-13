# Win32 Process Monitor

[![build](https://github.com/Sunless-LFL/win32-process-monitor./actions/workflows/build.yml/badge.svg)](https://github.com/Sunless-LFL/win32-process-monitor./actions/workflows/build.yml)

A small Windows process monitor written in C++ against the raw Win32 API. It lists running processes, polls for new ones, and runs a behaviour rule that flags a classic malicious-document pattern: **a PDF reader starting a shell or a script host** (for example `AcroRd32.exe → powershell.exe`).

> Learning project. It is useful for understanding how process telemetry works on Windows; it is not an EDR and should not be relied on for protection.

## How it works

```mermaid
flowchart LR
    A["CreateToolhelp32Snapshot<br/>(every 2 s)"] --> B["Copy snapshot<br/>PID → name map"]
    B --> C{"PID seen<br/>before?"}
    C -- no --> D["ProcessEvent<br/>name · parent name · path"]
    C -- yes --> A
    D --> E["RuleEngine::Evaluate"]
    E -- "PDF reader → shell" --> F["[ALERT][HIGH]"]
    E -- otherwise --> G["[NEW] process details"]
    D -. "OpenProcess +<br/>QueryFullProcessImageName" .-> H[("image path")]
```

| File | Responsibility |
| --- | --- |
| `main.cpp` | Optional initial listing, then the 2-second polling loop |
| `GetProcess.cpp` | Phase 1: full listing of running processes |
| `ProcessesMonitor.cpp` | Snapshot, new-PID detection, parent-name lookup, builds `ProcessEvent` |
| `RuleEngine.h/.cpp` | Case-insensitive parent/child rule (PDF readers × shells and script hosts) |
| `tests/rule_engine_tests.cpp` | Unit tests for the rule engine |
| `tools/fake_pdf_reader.cpp` | Harmless demo helper built as `SumatraPDF.exe`, starts `cmd.exe /c timeout` |
| `tools/demo.ps1` | End-to-end demonstration used by CI |

**Rule 1 – document reader spawning a shell.** Parents: `AcroRd32.exe`, `Acrobat.exe`, `SumatraPDF.exe`, `FoxitPDFReader.exe`, `FoxitReader.exe`, `msedge.exe`, `chrome.exe`. Children: `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`.

## Build

Requirements: Windows, CMake ≥ 3.16 and either Visual Studio (MSVC) or MinGW-w64. The project is built as a Unicode application.

```powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Without CMake, with MinGW-w64 g++:

```bash
g++ -std=c++17 -Wall -Wextra -DUNICODE -D_UNICODE -municode main.cpp GetProcess.cpp ProcessesMonitor.cpp RuleEngine.cpp -o ProcessMonitor.exe
g++ -std=c++17 -DUNICODE -D_UNICODE tests/rule_engine_tests.cpp RuleEngine.cpp -o rule_engine_tests.exe
```

## Usage

```powershell
build\Release\ProcessMonitor.exe            # list running processes, then watch
build\Release\ProcessMonitor.exe --watch    # only watch for new processes
```

Run it from an elevated prompt to read the image path of more processes; without elevation, protected and other users' processes show `ACCESS DENIED`.

### Reproducing an alert safely

`tools/demo.ps1` starts the monitor, then runs the demo helper `SumatraPDF.exe`, which does nothing but start `cmd.exe /c timeout /t 6`. The monitor reports it as:

```text
[ALERT][HIGH] PDF reader spawned suspicious child process
  Parent: SumatraPDF.exe (PID …)
  Child : cmd.exe (PID …)
  Path  : C:\Windows\System32\cmd.exe
```

The GitHub Actions workflow builds the project with MSVC, runs the unit tests and runs this demo on every push; the full monitor output is in the job log.

> **Antivirus note.** Microsoft Defender may flag a locally built, unsigned `ProcessMonitor.exe` as "potentially unwanted" because it enumerates every process. Build from source and review the code; do not disable your antivirus for it.

## Limitations

- **Polling, not events.** A process that starts and exits between two snapshots (2 s) is never seen. Real-time coverage needs ETW (`Microsoft-Windows-Kernel-Process`) or WMI `Win32_ProcessStartTrace`.
- **Parent names come from the same snapshot.** If the parent has already exited, the parent name is empty and the rule cannot match. PIDs are reused by Windows, so a parent PID can in rare cases point to an unrelated process.
- **Name-based matching.** Rules compare executable names only; a renamed binary is not recognised. Command lines, signatures and hashes are not inspected.
- `ListProcessModules` and `ListProcessThreads` are placeholders.
- One built-in rule; there is no configuration file and no log output besides the console.

## Roadmap

1. Replace polling with ETW process-start events.
2. Capture command lines and verify image signatures.
3. Load rules from a JSON/YAML file and write alerts as JSON lines.
