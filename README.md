# Win32 Process Monitor  /  Snapshot comparison

**Windows · C++17 · Experimental**  
Which processes appeared since the previous successful sample? A two-second poll compares process IDs and image names, then evaluates new observations against a parent/child rule.

> **Release hold** — Windows protection blocked a local MinGW build during verification. The live monitor remains unverified. Leave security controls enabled. Do not distribute binaries pending review.

```mermaid
flowchart TD
  A[Tool Help snapshot] --> B{Complete?}
  B -->|No| C[Keep last baseline]
  B -->|Yes| D[Compare PID and name]
  D --> E[Resolve parent within sample]
  E --> F[Evaluate new observations]
```

## Build and test on Windows

The remote name ends with a period. Supply the destination explicitly on Windows. Use Visual Studio with Desktop development for C++ and CMake.

```powershell
git clone https://github.com/Sunless-LFL/win32-process-monitor..git process-monitor
cd process-monitor
cmake -S . -B build
cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
```

![Console output from the rule test](docs/run.svg)

The test passes names as strings. It starts no child processes. Missing parents and ordinary children must stay quiet. Browser matches are ambiguous. A match cannot establish that a PDF was opened.

Polling can miss short-lived processes and same-name PID reuse. Parent IDs can be recycled. Paths may be inaccessible. Console output can include private paths.

## Provenance

The original snapshot and polling work shares code with [XelVision](https://github.com/Sunless-LFL/XelVision). The revised implementation replaces the polling loop and connects the existing rule engine. Confirm upstream rights before redistributing any historical code.
