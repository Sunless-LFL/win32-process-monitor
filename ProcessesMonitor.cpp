#include "headers.h"
#include "RuleEngine.h"
#include <map>
#include <vector>

// Returns the full image path of a process, or a short reason when Windows
// does not allow it (protected and other users' processes).
static std::wstring GetImagePath(DWORD pid, DWORD& priorityClass)
{
    priorityClass = 0;
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProcess == NULL)
    {
        return L"ACCESS DENIED (OpenProcess)";
    }

    priorityClass = GetPriorityClass(hProcess);

    std::wstring result = L"ACCESS DENIED";
    DWORD size = 512;
    std::vector<TCHAR> buffer(size);
    if (QueryFullProcessImageName(hProcess, 0, buffer.data(), &size))
    {
        result.assign(buffer.data(), size);
    }
    else if (GetLastError() == ERROR_INSUFFICIENT_BUFFER)
    {
        size = 32768;
        buffer.resize(size);
        if (QueryFullProcessImageName(hProcess, 0, buffer.data(), &size))
        {
            result.assign(buffer.data(), size);
        }
    }
    CloseHandle(hProcess);
    return result;
}

// Takes a snapshot, reports every PID not seen before and passes it to the rule engine.
// With report == false the snapshot only fills seenPIDs (used once at start-up, so
// processes listed by GetProcessList() are not reported a second time).
BOOL DetectNewProcess(set<DWORD>& seenPIDs, RuleEngine& rules, bool report)
{
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE)
    {
        print_error(TEXT("CreateToolhelp32Snapshot (of process)"));
        return FALSE;
    }

    // First pass: copy the snapshot so parent names can be looked up by PID.
    std::vector<PROCESSENTRY32> entries;
    std::map<DWORD, std::wstring> names;
    PROCESSENTRY32 entry;
    entry.dwSize = sizeof(PROCESSENTRY32);
    if (Process32First(hSnap, &entry))
    {
        do
        {
            entries.push_back(entry);
            names[entry.th32ProcessID] = entry.szExeFile;
        }
        while (Process32Next(hSnap, &entry));
    }
    CloseHandle(hSnap);

    // Second pass: handle the processes that are new since the last poll.
    for (const PROCESSENTRY32& p : entries)
    {
        DWORD pid = p.th32ProcessID;
        if (seenPIDs.find(pid) != seenPIDs.end())
        {
            continue;
        }
        seenPIDs.insert(pid);
        if (!report)
        {
            continue;
        }

        ProcessEvent event;
        event.pid = pid;
        event.parentPid = p.th32ParentProcessID;
        event.name = p.szExeFile;
        std::map<DWORD, std::wstring>::const_iterator parent = names.find(p.th32ParentProcessID);
        if (parent != names.end())
        {
            event.parentName = parent->second;
        }
        event.path = GetImagePath(pid, dwPriorityClass);

        _tprintf(TEXT("\n-------------------------------------------------------"));
        _tprintf(TEXT("\n[NEW] %s"), event.name.c_str());
        _tprintf(TEXT("\n-------------------------------------------------------"));
        _tprintf(TEXT("\n  Process ID        = %lu"), pid);
        _tprintf(TEXT("\n  Parent            = %lu (%s)"), event.parentPid,
                 event.parentName.empty() ? TEXT("exited") : event.parentName.c_str());
        _tprintf(TEXT("\n  Thread count      = %lu"), p.cntThreads);
        _tprintf(TEXT("\n  Priority base     = %ld"), p.pcPriClassBase);
        if (dwPriorityClass)
        {
            _tprintf(TEXT("\n  Priority class    = %lu"), dwPriorityClass);
        }
        _tprintf(TEXT("\n  Full path         = %s\n"), event.path.c_str());

        rules.Evaluate(event);
    }
    return TRUE;
}
