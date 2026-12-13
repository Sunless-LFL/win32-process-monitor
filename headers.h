#pragma once
#include <windows.h>
#include <tlhelp32.h>
#include <map>
#include <string>

struct ProcessEvent {
    std::wstring name, parentName, path;
};

using Snapshot = std::map<DWORD, PROCESSENTRY32W>;
bool capture(Snapshot& result);
bool pollProcesses(Snapshot& previous, bool baseline);
