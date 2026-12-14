// Least-privilege source. New processes are discovered by comparing Tool Help
// snapshots; each one's creation time comes from the kernel (GetProcessTimes),
// so the start time is exact even though discovery waits for the next pass.
// Exits are event-driven: a thread-pool wait on a SYNCHRONIZE handle fires
// when the process ends and reads its exact exit time and code. Holding the
// handle also keeps the PID from being reused until the exit is recorded.
// A process that starts and exits between two passes is not seen; the ETW
// source does not have that gap.
#include "Telemetry.h"

#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace watcher {
namespace {

class SnapshotSource;

struct ExitWait {
    SnapshotSource* owner;
    HANDLE process;
    uint32_t pid;
    uint64_t created;
    PTP_WAIT wait = nullptr;
};

class SnapshotSource : public Source {
public:
    explicit SnapshotSource(unsigned intervalMs) : interval_(intervalMs) {}
    ~SnapshotSource() override { Stop(); }

    const char* name() const override { return "snapshot"; }

    bool Start(Queue& queue, std::string& reason) override
    {
        queue_ = &queue;
        stop_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stop_) {
            reason = "event_create_failed";
            return false;
        }
        if (!Pass(true)) {
            reason = "snapshot_failed";
            return false;
        }
        thread_ = std::thread([this] {
            while (WaitForSingleObject(stop_, interval_) == WAIT_TIMEOUT) {
                if (!Pass(false)) Note("snapshot_incomplete");
            }
        });
        return true;
    }

    void Stop() override
    {
        if (stop_) SetEvent(stop_);
        if (thread_.joinable()) thread_.join();
        std::vector<ExitWait*> pending;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& [ctx, _] : waits_) pending.push_back(ctx);
            waits_.clear();  // callbacks that run from now on find nothing to own
        }
        for (ExitWait* w : pending) {
            SetThreadpoolWait(w->wait, nullptr, nullptr);
            WaitForThreadpoolWaitCallbacks(w->wait, TRUE);
            CloseThreadpoolWait(w->wait);
            CloseHandle(w->process);
            delete w;
        }
        if (stop_) {
            CloseHandle(stop_);
            stop_ = nullptr;
        }
    }

    static VOID CALLBACK OnExit(PTP_CALLBACK_INSTANCE, PVOID param, PTP_WAIT, TP_WAIT_RESULT)
    {
        auto* w = static_cast<ExitWait*>(param);
        SnapshotSource* self = w->owner;
        {
            std::lock_guard<std::mutex> lock(self->mutex_);
            if (!self->waits_.erase(w)) return;  // Stop() owns it
            self->exitedPids_.push_back(w->pid);
        }
        RawEvent e;
        e.kind = RawEvent::Kind::End;
        e.pid = w->pid;
        e.created = w->created;
        e.observed = NowFileTime();
        FILETIME c, x, k, u;
        if (GetProcessTimes(w->process, &c, &x, &k, &u)) {
            e.exited = ToU64(x);
            e.exitExact = true;
        } else {
            e.exited = e.observed;
        }
        DWORD code = 0;
        if (GetExitCodeProcess(w->process, &code)) {
            e.hasExitCode = true;
            e.exitCode = code;
        }
        self->queue_->Push(std::move(e));
        CloseHandle(w->process);
        CloseThreadpoolWait(w->wait);  // allowed from the callback; freed after it returns
        delete w;
    }

private:
    struct Known {
        std::wstring name;
        bool waiting;
    };

    unsigned interval_;
    Queue* queue_ = nullptr;
    HANDLE stop_ = nullptr;
    std::thread thread_;
    std::mutex mutex_;
    std::unordered_map<ExitWait*, bool> waits_;
    std::vector<uint32_t> exitedPids_;            // filled by callbacks, drained each pass
    std::unordered_map<uint32_t, Known> known_;   // touched only by the snapshot thread

    void Note(const char* code)
    {
        RawEvent e;
        e.note = code;
        e.observed = NowFileTime();
        queue_->Push(std::move(e));
    }

    bool Pass(bool baseline)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (uint32_t pid : exitedPids_) known_.erase(pid);  // the PID may now be reused
            exitedPids_.clear();
        }
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return false;
        PROCESSENTRY32W row{};
        row.dwSize = sizeof(row);
        const uint64_t now = NowFileTime();
        std::unordered_set<uint32_t> seen;
        std::vector<std::pair<RawEvent, HANDLE>> fresh;
        if (Process32FirstW(snap, &row)) {
            do {
                const uint32_t pid = row.th32ProcessID;
                if (pid == 0) continue;
                seen.insert(pid);
                const auto it = known_.find(pid);
                if (it != known_.end() && it->second.name == row.szExeFile) continue;
                if (it != known_.end() && !it->second.waiting) EmitEnd(pid, now);  // reused under a new name
                RawEvent e;
                e.kind = RawEvent::Kind::Start;
                e.pid = pid;
                e.ppid = row.th32ParentProcessID;
                e.name = row.szExeFile;
                e.observed = now;
                e.baseline = baseline;
                HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
                const bool waitable = h != nullptr;
                if (!h) h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                if (h) {
                    FILETIME c, x, k, u;
                    if (GetProcessTimes(h, &c, &x, &k, &u)) e.created = ToU64(c);
                    std::wstring buf(32768, L'\0');
                    DWORD len = static_cast<DWORD>(buf.size());
                    if (QueryFullProcessImageNameW(h, 0, buf.data(), &len)) e.path = buf.substr(0, len);
                    if (!waitable) {
                        CloseHandle(h);
                        h = nullptr;
                    }
                }
                fresh.emplace_back(std::move(e), h);
            } while (Process32NextW(snap, &row));
        }
        const bool complete = GetLastError() == ERROR_NO_MORE_FILES;
        CloseHandle(snap);

        // Parents before children within one pass: order by creation time.
        std::stable_sort(fresh.begin(), fresh.end(), [](const auto& a, const auto& b) {
            return (a.first.created ? a.first.created : UINT64_MAX) < (b.first.created ? b.first.created : UINT64_MAX);
        });
        for (auto& [e, h] : fresh) {
            const uint32_t pid = e.pid;
            const uint64_t created = e.created;
            const std::wstring name = e.name;
            queue_->Push(std::move(e));
            known_[pid] = Known{name, h != nullptr && Watch(h, pid, created)};
        }
        if (complete) {
            // Gone without a wait (no SYNCHRONIZE access): the exit time is approximate.
            for (auto it = known_.begin(); it != known_.end();) {
                if (seen.count(it->first)) {
                    ++it;
                    continue;
                }
                if (!it->second.waiting) EmitEnd(it->first, now);
                it = known_.erase(it);
            }
        }
        return complete;
    }

    void EmitEnd(uint32_t pid, uint64_t now)
    {
        RawEvent e;
        e.kind = RawEvent::Kind::End;
        e.pid = pid;
        e.exited = now;
        e.observed = now;
        queue_->Push(std::move(e));
    }

    // Takes ownership of h. Returns true when an exit wait is armed.
    bool Watch(HANDLE h, uint32_t pid, uint64_t created)
    {
        auto* w = new ExitWait{this, h, pid, created};
        w->wait = CreateThreadpoolWait(&SnapshotSource::OnExit, w, nullptr);
        if (!w->wait) {
            CloseHandle(h);
            delete w;
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            waits_[w] = true;
        }
        SetThreadpoolWait(w->wait, h, nullptr);  // h was opened with SYNCHRONIZE
        return true;
    }
};

}  // namespace

std::unique_ptr<Source> MakeSnapshotSource(unsigned intervalMs)
{
    return std::make_unique<SnapshotSource>(intervalMs);
}

}  // namespace watcher
