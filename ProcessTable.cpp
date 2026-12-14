#include "ProcessTable.h"

#include <algorithm>
#include <set>

namespace watcher {

const char* ToString(ParentLink link)
{
    switch (link) {
    case ParentLink::Resolved: return "resolved";
    case ParentLink::NotObserved: return "not_observed";
    case ParentLink::PidReused: return "pid_reused";
    case ParentLink::ExitedBefore: return "exited_before";
    default: return "none";
    }
}

ProcessTable::ProcessTable(std::string bootId, size_t historyLimit)
    : bootId_(std::move(bootId)), historyLimit_(historyLimit > 0 ? historyLimit : 1) {}

const Instance* ProcessTable::Start(uint32_t pid, uint32_t ppid, uint64_t created, uint64_t observed,
                                    const std::wstring& name, const std::wstring& path, bool baseline)
{
    const auto running = live_.find(pid);
    if (running != live_.end()) {
        Instance& old = all_[running->second];
        // Same instance seen again (snapshot after event, or a repeated snapshot).
        if ((created != 0 && old.created == created) || (created == 0 && old.name == name)) return nullptr;
        // The PID was reused and the exit was missed: close the old instance now.
        old.exited = created != 0 ? created : observed;
        old.exitExact = false;
        exitedOrder_.push_back(old.id);
        live_.erase(running);
    }
    Instance inst;
    inst.pid = pid;
    inst.ppid = ppid;
    inst.created = created;
    inst.observed = observed;
    inst.name = name;
    inst.path = path;
    inst.baseline = baseline;
    inst.id = bootId_ + "." + std::to_string(pid) + "." +
              (created != 0 ? std::to_string(created) : "o" + std::to_string(++sequence_));
    if (all_.count(inst.id)) return nullptr;
    Resolve(inst);
    const std::string id = inst.id;
    all_.emplace(id, std::move(inst));
    live_[pid] = id;
    byPid_[pid].push_back(id);
    Prune();
    return &all_[id];
}

void ProcessTable::Resolve(Instance& child)
{
    if (child.ppid == 0 || child.ppid == child.pid) {
        child.parentLink = ParentLink::None;
        return;
    }
    const auto it = byPid_.find(child.ppid);
    if (it == byPid_.end()) {
        child.parentLink = ParentLink::NotObserved;
        return;
    }
    // A child's start time: the creation time, or failing that, when it was seen.
    const uint64_t start = child.created != 0 ? child.created : child.observed;
    const Instance* best = nullptr;
    bool laterCandidate = false, exitedCandidate = false;
    for (const auto& id : it->second) {
        const Instance& p = all_[id];
        const uint64_t pstart = p.created != 0 ? p.created : p.observed;
        if (pstart > start) { laterCandidate = true; continue; }
        if (p.exited != 0 && p.exited < start) { exitedCandidate = true; continue; }
        if (!best || pstart > (best->created != 0 ? best->created : best->observed)) best = &p;
    }
    if (best) {
        child.parentId = best->id;
        child.parentLink = ParentLink::Resolved;
    } else {
        child.parentLink = laterCandidate ? ParentLink::PidReused
                         : exitedCandidate ? ParentLink::ExitedBefore : ParentLink::NotObserved;
    }
}

const Instance* ProcessTable::End(uint32_t pid, uint64_t created, uint64_t exitTime, bool exact,
                                  bool hasExitCode, uint32_t exitCode)
{
    const auto running = live_.find(pid);
    if (running == live_.end()) return nullptr;
    Instance& inst = all_[running->second];
    if (created != 0 && inst.created != 0 && inst.created != created) return nullptr;
    inst.exited = exitTime;
    inst.exitExact = exact;
    inst.hasExitCode = hasExitCode;
    inst.exitCode = exitCode;
    live_.erase(running);
    exitedOrder_.push_back(inst.id);
    Prune();
    return &inst;
}

const Instance* ProcessTable::Live(uint32_t pid) const
{
    const auto it = live_.find(pid);
    return it == live_.end() ? nullptr : &all_.at(it->second);
}

const Instance* ProcessTable::Find(const std::string& id) const
{
    const auto it = all_.find(id);
    return it == all_.end() ? nullptr : &it->second;
}

std::vector<const Instance*> ProcessTable::Ancestry(const Instance& child, size_t limit) const
{
    std::vector<const Instance*> out;
    std::set<std::string> seen{child.id};
    const Instance* cur = &child;
    while (out.size() < limit && !cur->parentId.empty()) {
        const Instance* parent = Find(cur->parentId);
        if (!parent || !seen.insert(parent->id).second) break;
        out.push_back(parent);
        cur = parent;
    }
    return out;
}

void ProcessTable::Prune()
{
    // Exited instances are kept so that late-discovered children can still be
    // linked; the oldest are dropped once the history limit is reached.
    while (exitedOrder_.size() > historyLimit_) {
        const std::string id = exitedOrder_.front();
        exitedOrder_.pop_front();
        const auto it = all_.find(id);
        if (it == all_.end()) continue;
        auto& ids = byPid_[it->second.pid];
        ids.erase(std::remove(ids.begin(), ids.end(), id), ids.end());
        if (ids.empty()) byPid_.erase(it->second.pid);
        all_.erase(it);
    }
}

}  // namespace watcher
