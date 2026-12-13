#include "headers.h"
#include "RuleEngine.h"
#include <iostream>

bool pollProcesses(Snapshot& previous, bool baseline) {
    Snapshot current;
    if (!capture(current)) return false;
    RuleEngine rules;
    for (const auto& [pid, row] : current) {
        auto old = previous.find(pid);
        if (old != previous.end() && std::wstring(old->second.szExeFile) == row.szExeFile)
            continue;

        ProcessEvent event{row.szExeFile, L"", L"unavailable"};
        auto parent = current.find(row.th32ParentProcessID);
        if (parent != current.end()) event.parentName = parent->second.szExeFile;
        DWORD priority = 0;
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (process) {
            priority = GetPriorityClass(process);
            std::wstring path(32768, L'\0');
            DWORD length = static_cast<DWORD>(path.size());
            if (QueryFullProcessImageNameW(process, 0, path.data(), &length))
                event.path = path.substr(0, length);
            CloseHandle(process);
        }
        std::wcout << (baseline ? L"[baseline] " : L"[new] ") << pid << L" " << event.name
                   << L" parent=" << row.th32ParentProcessID << L" threads=" << row.cntThreads
                   << L" base=" << row.pcPriClassBase << L" priority=" << priority
                   << L" path=" << event.path << std::endl;
        if (!baseline) rules.Evaluate(event);
    }
    previous.swap(current);
    return true;
}
