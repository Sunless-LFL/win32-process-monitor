#include "Telemetry.h"

#include <tlhelp32.h>

#include <algorithm>
#include <cwchar>
#include <mutex>
#include <utility>
#include <vector>

namespace watcher {

uint64_t ToU64(const FILETIME& ft)
{
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

uint64_t NowFileTime()
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return ToU64(ft);
}

std::string BootId(std::string& basis)
{
    DWORD value = 0, size = sizeof(value);
    const LSTATUS status = RegGetValueW(
        HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters",
        L"BootId", RRF_RT_REG_DWORD, nullptr, &value, &size);
    if (status == ERROR_SUCCESS) {
        basis = "boot_counter";
        return "boot-" + std::to_string(value);
    }
    // Fallback: boot time to the minute. A clock change during the boot can shift it.
    const uint64_t boot = NowFileTime() - GetTickCount64() * 10000ULL;
    basis = "boot_time";
    return "bt-" + std::to_string(boot / (60ULL * 10000000ULL));
}

std::wstring HostName()
{
    wchar_t buf[256];
    DWORD size = 256;
    if (GetComputerNameExW(ComputerNameDnsHostname, buf, &size)) return std::wstring(buf, size);
    size = 256;
    if (GetComputerNameW(buf, &size)) return std::wstring(buf, size);
    return L"";
}

std::wstring BaseName(const std::wstring& path)
{
    const auto slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

std::wstring DevicePathToDos(const std::wstring& path)
{
    static std::mutex lock;
    static std::vector<std::pair<std::wstring, std::wstring>> map;  // device prefix -> "C:"
    static ULONGLONG built = 0;
    std::lock_guard<std::mutex> guard(lock);
    if (map.empty() || GetTickCount64() - built > 60000) {  // drives can be mounted while running
        map.clear();
        wchar_t drive[] = L"A:";
        wchar_t target[1024];
        const DWORD drives = GetLogicalDrives();
        for (int i = 0; i < 26; ++i) {
            if (!(drives & (1u << i))) continue;
            drive[0] = static_cast<wchar_t>(L'A' + i);
            if (QueryDosDeviceW(drive, target, 1024)) map.emplace_back(target, drive);
        }
        built = GetTickCount64();
    }
    for (const auto& [device, letter] : map) {
        if (path.size() > device.size() && path[device.size()] == L'\\' &&
            _wcsnicmp(path.c_str(), device.c_str(), device.size()) == 0)
            return letter + path.substr(device.size());
    }
    return path;
}

bool SnapshotOnce(Queue& queue, uint64_t liveFrom)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W row{};
    row.dwSize = sizeof(row);
    std::vector<RawEvent> found;
    const uint64_t now = NowFileTime();
    if (Process32FirstW(snap, &row)) {
        do {
            if (row.th32ProcessID == 0) continue;  // Idle
            RawEvent e;
            e.kind = RawEvent::Kind::Start;
            e.pid = row.th32ProcessID;
            e.ppid = row.th32ParentProcessID;
            e.name = row.szExeFile;
            e.observed = now;
            if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, e.pid)) {
                FILETIME c, x, k, u;
                if (GetProcessTimes(h, &c, &x, &k, &u)) e.created = ToU64(c);
                std::wstring buf(32768, L'\0');
                DWORD len = static_cast<DWORD>(buf.size());
                if (QueryFullProcessImageNameW(h, 0, buf.data(), &len)) e.path = buf.substr(0, len);
                CloseHandle(h);
            }
            e.baseline = !(e.created != 0 && e.created >= liveFrom);
            found.push_back(std::move(e));
        } while (Process32NextW(snap, &row));
    }
    const bool complete = GetLastError() == ERROR_NO_MORE_FILES;
    CloseHandle(snap);
    // Parents before children: order by creation time, unknown times last.
    std::stable_sort(found.begin(), found.end(), [](const RawEvent& a, const RawEvent& b) {
        return (a.created ? a.created : UINT64_MAX) < (b.created ? b.created : UINT64_MAX);
    });
    for (auto& e : found) queue.Push(std::move(e));
    return complete;
}

}  // namespace watcher
