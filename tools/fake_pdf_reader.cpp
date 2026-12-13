// Demo helper: a harmless program that, when compiled as SumatraPDF.exe, starts
// "cmd.exe /c timeout /t 6" as a child process. It reproduces the parent/child
// pattern that the PDF rule detects, without opening any document.
#include <windows.h>
#include <cstdio>

int main()
{
    wchar_t command[] = L"cmd.exe /c timeout /t 6 /nobreak >nul";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
    {
        std::printf("CreateProcess failed: %lu\n", GetLastError());
        return 1;
    }
    std::printf("Started cmd.exe (PID %lu) from this process (PID %lu)\n", pi.dwProcessId, GetCurrentProcessId());
    WaitForSingleObject(pi.hProcess, INFINITE);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
