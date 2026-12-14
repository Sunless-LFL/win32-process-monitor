# Win32 Process Monitor

[![Verification](https://github.com/Sunless-LFL/win32-process-monitor/actions/workflows/verify.yml/badge.svg)](https://github.com/Sunless-LFL/win32-process-monitor/actions/workflows/verify.yml)

**C++17 · raw Win32 API · experimental**

A process monitor for Windows. It records process starts and exits with each process's lineage, then checks every new process against configurable rules. The default rule flags a common malicious-document pattern: **a PDF reader starting a shell or script host** (for example `AcroRd32.exe → powershell.exe`).

It observes and reports. It never terminates, suspends or blocks a process. It is a study of Windows process telemetry, not an EDR, and it does not replace antivirus protection.

```mermaid
flowchart TD
  subgraph Sources
    E["ETW: Microsoft-Windows-Kernel-Process<br/>(event-driven, needs elevation)"]
    S["Tool Help snapshots + kernel creation times<br/>exits via thread-pool waits (least privilege)"]
  end
  E --> Q[(Bounded queue)]
  S --> Q
  Q --> T["Process table: instance = boot + PID + creation time<br/>parent link only to an earlier, still running instance"]
  T --> I["Optional: SHA-256 and signature (offline, cached)"]
  I --> R["Rules file: parent / ancestor / child / path / unsigned"]
  R --> O["Console and JSON lines (FORMAT.md)"]
```

## What it records

- **Starts and exits** with the kernel's own creation and exit times, exit codes and lifetimes.
- **Instance identity.** Windows reuses PIDs, so each process is identified by boot, PID and creation time. A parent is linked only if it started first and was still running. If not, the link says why: `pid_reused`, `exited_before` or `not_observed`.
- **Ancestry.** Every alert carries the chain of resolved ancestors, for example `explorer.exe > powershell.exe > SumatraPDF.exe > cmd.exe`.
- **Image identity**, on request: SHA-256, and the Authenticode or catalog signature with its signer. Signatures are checked offline (no revocation lookups, cache-only retrieval), and results are cached per file version.
- **Its own cost**: CPU time, peak working set, queue high water, and dropped and lost events, written as the last record.

## Sources

| Source | When | Starts | Exits | Short-lived processes |
| --- | --- | --- | --- | --- |
| `etw` | Elevated, or a member of Performance Log Users | Event | Event | Seen |
| `snapshot` | Any user | Found at the next snapshot (default every 2 s); exact creation time from the kernel | Event, through a wait on the process handle, with the exact exit time. Inexact only when the process denies `SYNCHRONIZE` | Missed if it starts and exits between two snapshots |

`--source auto` (the default) tries ETW and falls back to snapshots. The session record says which source was used and why.

## Rules

```text
rule office_descendant_script HIGH
  description Office application has a script host among its descendants
  ancestor WINWORD.EXE EXCEL.EXE POWERPNT.EXE OUTLOOK.EXE
  child cmd.exe powershell.exe pwsh.exe wscript.exe cscript.exe mshta.exe
```

All conditions of a rule must hold, and the names on one line are alternatives. Names are compared without regard to case. Conditions: `parent`, `ancestor`, `child`, `path_contains`, `unsigned`. An unchecked signature never counts as unsigned. A rule on ancestry alone is rejected, because it would match every descendant. Errors report the line number.

- [`rules/default.rules`](rules/default.rules) is the built-in rule. Parents: `AcroRd32.exe`, `Acrobat.exe`, `SumatraPDF.exe`, `FoxitPDFReader.exe`, `FoxitReader.exe`, `msedge.exe`, `chrome.exe`. Children: `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`.
- [`rules/examples.rules`](rules/examples.rules) adds behavioural examples (Office descendants, unsigned images from Downloads or Temp, script hosts starting shells). It is not active by default.

A match is a lead for review, not proof of compromise. Browser parents in particular are ambiguous: a match does not prove a PDF was opened.

## Usage

```powershell
monitor.exe                                   # auto source, console output, until Ctrl+C
monitor.exe --once                            # list running processes and exit
monitor.exe --export case.jsonl --hash --signature --duration 3600
monitor.exe --rules rules\examples.rules --quiet
monitor.exe --help
```

`--export` writes the JSON lines described in [FORMAT.md](FORMAT.md), and refuses to overwrite an existing file. The export holds host names, image names and paths: it is local evidence. Only the alert lines say `detected`. Nothing in the output is a confirmed incident.

## Resource use

Measured on one laptop (Windows 11, i7-14650HX, about 350 running processes), with the snapshot source at the default 2 s interval and no hashing:

| Run | CPU time | Peak working set |
| --- | --- | --- |
| 30 s, including the startup baseline | 375 ms | 8.1 MiB |
| 150 s, the same run continued | 1,375 ms (about 8 ms of CPU per second after startup, or 0.8% of one core) | 8.2 MiB |

With `--hash --signature`, startup costs about 1.6 s more CPU, because every image already running is checked once. Later starts hit the cache. The peak working set rises to about 25 MiB, which the signature APIs account for. Almost all of the steady-state cost is the snapshot itself. The ETW source does no periodic work at all. These are single measurements, not a benchmark suite: reproduce them with `--duration` and the `stats` record.

## Build and test

Windows with Visual Studio (Desktop development with C++) and CMake 3.16+:

```powershell
git clone https://github.com/Sunless-LFL/win32-process-monitor.git
cd win32-process-monitor
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The rules, process table, JSON writer and queue have no Windows dependency, so their tests also run on Linux:

```sh
g++ -std=c++17 -Wall -Wextra -Werror Rules.cpp RuleEngine.cpp test_rules.cpp -o rule_checks && ./rule_checks
g++ -std=c++17 -Wall -Wextra -Werror -pthread Rules.cpp ProcessTable.cpp test_core.cpp -o core_checks && ./core_checks
```

| File | Role |
| --- | --- |
| `main.cpp` | Options, source selection, consumer loop, console and JSON output |
| `SnapshotSource.cpp` | Least-privilege source: snapshots, creation times, thread-pool exit waits |
| `EtwSource.cpp` | Real-time ETW session on `Microsoft-Windows-Kernel-Process` (TDH property decoding) |
| `Platform.cpp` | Boot ID, host name, device-path translation, one-shot snapshot |
| `ImageIdentity.cpp` | SHA-256 (CNG) and signature checks (WinVerifyTrust, catalogs) |
| `ProcessTable.cpp` | Portable instance identity, parent resolution, ancestry, bounded history |
| `Rules.cpp`, `RuleEngine.cpp` | Portable rules-file parser and matcher; the original single-rule interface |
| `test_core.cpp`, `test_rules.cpp` | Portable tests with synthetic data |
| `tools/fake_pdf_reader.cpp` | Harmless helper built as `SumatraPDF.exe`. It only starts `cmd.exe /c timeout` |
| `tools/demo.ps1` | Runs the monitor and the helper, and checks the console alert and the JSON lines |

## Verification

[CI](.github/workflows/verify.yml) runs on every pull request:

- **Ubuntu:** the portable tests with `-Werror` (the core tests under AddressSanitizer and UBSan), then a MinGW cross-compile of every Windows target.
- **Windows:** MSVC build and `ctest`, then `tools/demo.ps1` twice: once with the snapshot source and once with ETW, since the runner is elevated. Each run requires the alert on the console, plus a JSON alert whose process resolves to `cmd.exe` with parent `SumatraPDF.exe`, exact start and exit times, a valid catalog signature for `cmd.exe`, an unsigned helper, and no dropped events. Both rules files must parse.

> **Microsoft Defender** has removed locally built, unsigned MinGW binaries during development, including the rule test. Keep protection on and do not add exclusions. The CI runners provide the execution evidence. Do not distribute binaries until the detection is understood. See [RELEASE.md](RELEASE.md).

## Limitations

- **Snapshot source:** a process that starts and exits between two snapshots is missed. Use ETW where elevation is acceptable.
- **Parents that exit early:** in snapshot mode a parent that has already exited when its child is found cannot be named. The link is then `not_observed` and parent rules cannot match.
- **No command lines.** Reading another process's command line needs more access than the least-privilege path uses.
- **Names, not provenance:** a renamed binary matches by its new name. Combine `path_contains` and `unsigned` conditions for stronger leads.
- Paths of protected processes need elevation. The boot ID falls back to the boot time when the boot counter cannot be read.

## Roadmap

1. Command lines from ETW (`ProcessStart` does not carry them; this needs the kernel process rundown or another provider).
2. Per-rule allow lists for known-good parent and child pairs.
3. A documented, versioned exchange of these records with other local tools.

## Provenance

The original snapshot and polling work shares code with [XelVision](https://github.com/Sunless-LFL/XelVision), a fork of a collaborative project. Version 0.2 replaces that code with the sources above. Confirm upstream rights before redistributing historical code.
