// Windows telemetry sources. Each source turns operating-system signals into
// RawEvents on a bounded queue; the monitor thread does everything else.
#pragma once

#include <windows.h>

#include <cstdint>
#include <memory>
#include <string>

#include "EventQueue.h"

namespace watcher {

struct RawEvent {
    enum class Kind { Start, End, Note } kind = Kind::Note;
    uint32_t pid = 0, ppid = 0;
    uint64_t created = 0;     // kernel creation time, FILETIME units; 0 if unreadable
    uint64_t exited = 0;
    uint64_t observed = 0;    // when the source saw it
    bool exitExact = false;
    bool hasExitCode = false;
    uint32_t exitCode = 0;
    bool baseline = false;
    std::wstring name, path;
    std::string note;         // Kind::Note: fixed vocabulary, never a path or value
};

using Queue = EventQueue<RawEvent>;

class Source {
public:
    virtual ~Source() = default;
    // Starts delivering events. On failure returns false and a fixed-vocabulary reason.
    virtual bool Start(Queue& queue, std::string& reason) = 0;
    virtual void Stop() = 0;
    virtual const char* name() const = 0;
    virtual uint64_t lost() const { return 0; }  // events the operating system reports as lost
};

std::unique_ptr<Source> MakeSnapshotSource(unsigned intervalMs);
std::unique_ptr<Source> MakeEtwSource();

// One Tool Help pass: every running process as a Start. Processes created at or
// after `liveFrom` are not marked as baseline (they started while monitoring).
bool SnapshotOnce(Queue& queue, uint64_t liveFrom);

uint64_t NowFileTime();
uint64_t ToU64(const FILETIME& ft);
// A per-boot identifier: the kernel's boot counter when readable, else the
// boot time to the minute. `basis` is "boot_counter" or "boot_time".
std::string BootId(std::string& basis);
std::wstring HostName();
std::wstring DevicePathToDos(const std::wstring& path);  // \Device\HarddiskVolumeN\... -> C:\...
std::wstring BaseName(const std::wstring& path);

}  // namespace watcher
