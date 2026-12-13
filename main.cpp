#include "headers.h"
#include "RuleEngine.h"

// Usage:
//   ProcessMonitor.exe            list running processes, then watch for new ones
//   ProcessMonitor.exe --watch    skip the initial list and only watch
int _tmain(int argc, TCHAR* argv[])
{
    set<DWORD> seenPIDs;
    RuleEngine rules;

    bool listFirst = !(argc > 1 && _tcscmp(argv[1], TEXT("--watch")) == 0);

    // Phase 1: log all existing processes
    if (listFirst)
    {
        GetProcessList();
    }

    // Remember what is already running so it is not reported as new.
    DetectNewProcess(seenPIDs, rules, false);
    _tprintf(TEXT("\nWatching for new processes every 2 seconds (Ctrl+C to stop)...\n"));
    fflush(stdout);

    // Phase 2 + 3: poll for new processes and evaluate the rules on each one
    while (true)
    {
        Sleep(2000);
        DetectNewProcess(seenPIDs, rules, true);
        fflush(stdout);
    }

    return 0;
}
