// Process instances, parent resolution and ancestry. Portable, tested on Linux.
//
// Windows reuses process IDs, so a PID alone does not name a process. An
// instance is a PID plus its kernel creation time within one boot. A parent
// link is drawn only to an instance with the parent PID that started no later
// than the child and had not exited before the child started.
#pragma once

#include <cstdint>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

namespace watcher {

enum class ParentLink {
    Resolved,      // linked to an earlier, still running instance
    NotObserved,   // no instance with that PID was ever seen
    PidReused,     // the PID now belongs to a process that started after the child
    ExitedBefore,  // the only candidate exited before the child started
    None,          // no parent PID (System, Idle) or unknown child start
};

const char* ToString(ParentLink link);

struct Instance {
    std::string id;            // <boot>.<pid>.<creation> or <boot>.<pid>.o<sequence>
    uint32_t pid = 0;
    uint32_t ppid = 0;
    uint64_t created = 0;      // FILETIME units (100 ns since 1601, UTC); 0 if unknown
    uint64_t observed = 0;     // when this monitor first saw it
    uint64_t exited = 0;       // 0 while running or unknown
    bool exitExact = false;
    bool hasExitCode = false;
    uint32_t exitCode = 0;
    bool baseline = false;     // already running when monitoring began
    std::wstring name, path;
    std::string parentId;      // empty unless Resolved
    ParentLink parentLink = ParentLink::None;
};

class ProcessTable {
public:
    explicit ProcessTable(std::string bootId, size_t historyLimit = 4096);

    // Records a start. Returns nullptr if this instance is already known.
    // created == 0 means the creation time could not be read.
    const Instance* Start(uint32_t pid, uint32_t ppid, uint64_t created, uint64_t observed,
                          const std::wstring& name, const std::wstring& path, bool baseline);

    // Records an exit. created == 0 ends the live instance with that PID.
    // Returns nullptr when no matching live instance exists.
    const Instance* End(uint32_t pid, uint64_t created, uint64_t exitTime, bool exact,
                        bool hasExitCode = false, uint32_t exitCode = 0);

    const Instance* Live(uint32_t pid) const;
    const Instance* Find(const std::string& id) const;
    // Nearest first, at most `limit` entries; stops at a missing or repeated link.
    std::vector<const Instance*> Ancestry(const Instance& child, size_t limit = 16) const;

    size_t liveCount() const { return live_.size(); }
    size_t retained() const { return all_.size(); }

private:
    std::string bootId_;
    size_t historyLimit_;
    uint64_t sequence_ = 0;
    std::unordered_map<std::string, Instance> all_;
    std::unordered_map<uint32_t, std::string> live_;      // pid -> id of the running instance
    std::unordered_map<uint32_t, std::vector<std::string>> byPid_;
    std::deque<std::string> exitedOrder_;                 // oldest exit first, for pruning

    void Resolve(Instance& child);
    void Prune();
};

}  // namespace watcher
