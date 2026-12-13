#pragma once
#include <windows.h>
#include <tlhelp32.h>
#include <tchar.h>
#include <stdio.h>
#include <iostream>
#include <set>
#include <string>

using namespace std;

// The project is built as a Unicode application (UNICODE / _UNICODE),
// so TCHAR is wchar_t and process names can be copied into std::wstring.
#ifndef UNICODE
#error "Build with UNICODE and _UNICODE defined (see CMakeLists.txt or README)."
#endif

// Information about one newly observed process, passed to the rule engine.
struct ProcessEvent
{
    DWORD pid = 0;
    DWORD parentPid = 0;
    std::wstring name;        // e.g. cmd.exe
    std::wstring parentName;  // empty if the parent has already exited
    std::wstring path;        // full image path, or a short reason if unavailable
};

class RuleEngine;

// Global variables
extern DWORD dwPriorityClass;
extern HANDLE hProcessSnap;
extern PROCESSENTRY32 pe32;

// Function prototypes
BOOL GetProcessList();
BOOL DetectNewProcess(set<DWORD>& seenPIDs, RuleEngine& rules, bool report);
BOOL ListProcessModules(DWORD dwPID);
BOOL ListProcessThreads(DWORD dwOwnerPID);
void print_error(TCHAR const* msg);
