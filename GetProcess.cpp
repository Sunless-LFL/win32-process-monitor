#include "headers.h"

bool capture(Snapshot& result) {
    HANDLE handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (handle == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W row{};
    row.dwSize = sizeof(row);
    if (!Process32FirstW(handle, &row)) {
        CloseHandle(handle);
        return false;
    }
    do {
        result[row.th32ProcessID] = row;
    } while (Process32NextW(handle, &row));
    const bool complete = GetLastError() == ERROR_NO_MORE_FILES;
    CloseHandle(handle);
    return complete;
}
