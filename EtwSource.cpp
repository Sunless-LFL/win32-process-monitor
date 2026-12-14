// Event-driven source: a private real-time ETW session on the
// Microsoft-Windows-Kernel-Process provider (process keyword only). Every start
// and stop arrives as an event, including processes that live for a few
// milliseconds, with the kernel's creation and exit times. Nothing polls.
//
// Starting a session needs administrator rights or membership of Performance
// Log Users; without them Start() fails with "etw_access_denied" and the
// monitor uses the snapshot source instead.
#include "Telemetry.h"

#include <evntcons.h>
#include <evntrace.h>
#include <tdh.h>

#include <cstddef>
#include <cstring>
#include <thread>
#include <vector>

namespace watcher {
namespace {

// {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
const GUID kKernelProcess = {0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}};
const ULONGLONG kKeywordProcess = 0x10;  // WINEVENT_KEYWORD_PROCESS
const wchar_t kSessionName[] = L"SUNLESS-Watcher";

struct Properties {
    EVENT_TRACE_PROPERTIES header;
    wchar_t name[64];
};

void InitProperties(Properties& p)
{
    std::memset(&p, 0, sizeof(p));
    p.header.Wnode.BufferSize = sizeof(p);
    p.header.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p.header.Wnode.ClientContext = 2;  // system time stamps
    p.header.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p.header.BufferSize = 16;          // KB; process events are small and rare
    p.header.MinimumBuffers = 2;
    p.header.MaximumBuffers = 8;
    p.header.FlushTimer = 1;           // seconds
    p.header.LoggerNameOffset = offsetof(Properties, name);
}

bool ReadProperty(PEVENT_RECORD rec, const wchar_t* name, std::vector<BYTE>& out)
{
    PROPERTY_DATA_DESCRIPTOR d{};
    d.PropertyName = reinterpret_cast<ULONGLONG>(name);
    d.ArrayIndex = ULONG_MAX;
    ULONG size = 0;
    if (TdhGetPropertySize(rec, 0, nullptr, 1, &d, &size) != ERROR_SUCCESS || size == 0) return false;
    out.resize(size);
    return TdhGetProperty(rec, 0, nullptr, 1, &d, size, out.data()) == ERROR_SUCCESS;
}

template <typename T>
bool Read(PEVENT_RECORD rec, const wchar_t* name, T& value)
{
    std::vector<BYTE> buf;
    if (!ReadProperty(rec, name, buf) || buf.size() < sizeof(T)) return false;
    std::memcpy(&value, buf.data(), sizeof(T));
    return true;
}

bool ReadString(PEVENT_RECORD rec, const wchar_t* name, std::wstring& value)
{
    std::vector<BYTE> buf;
    if (!ReadProperty(rec, name, buf)) return false;
    value.assign(reinterpret_cast<const wchar_t*>(buf.data()), buf.size() / sizeof(wchar_t));
    while (!value.empty() && value.back() == L'\0') value.pop_back();
    return true;
}

class EtwSource : public Source {
public:
    ~EtwSource() override { Stop(); }
    const char* name() const override { return "etw"; }
    uint64_t lost() const override { return lost_; }

    bool Start(Queue& queue, std::string& reason) override
    {
        queue_ = &queue;
        Properties props;
        InitProperties(props);
        ULONG status = StartTraceW(&session_, kSessionName, &props.header);
        if (status == ERROR_ALREADY_EXISTS) {  // left behind by an earlier run that did not stop cleanly
            InitProperties(props);
            ControlTraceW(0, kSessionName, &props.header, EVENT_TRACE_CONTROL_STOP);
            InitProperties(props);
            status = StartTraceW(&session_, kSessionName, &props.header);
        }
        if (status != ERROR_SUCCESS) {
            session_ = 0;
            reason = status == ERROR_ACCESS_DENIED ? "etw_access_denied" : "etw_session_failed";
            return false;
        }
        status = EnableTraceEx2(session_, &kKernelProcess, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION,
                                kKeywordProcess, 0, 0, nullptr);
        if (status != ERROR_SUCCESS) {
            reason = "etw_enable_failed";
            Stop();
            return false;
        }
        EVENT_TRACE_LOGFILEW log{};
        log.LoggerName = const_cast<wchar_t*>(kSessionName);
        log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.EventRecordCallback = &EtwSource::OnEvent;
        log.Context = this;
        trace_ = OpenTraceW(&log);
        if (trace_ == INVALID_PROCESSTRACE_HANDLE) {
            trace_ = 0;
            reason = "etw_open_failed";
            Stop();
            return false;
        }
        const uint64_t from = NowFileTime();
        thread_ = std::thread([this] { ProcessTrace(&trace_, 1, nullptr, nullptr); });
        // Processes already running. Anything created after `from` is also
        // delivered by ETW; the process table keeps whichever arrives first.
        if (!SnapshotOnce(queue, from)) {
            RawEvent e;
            e.note = "baseline_incomplete";
            e.observed = NowFileTime();
            queue.Push(std::move(e));
        }
        return true;
    }

    void Stop() override
    {
        if (session_) {
            Properties props;
            InitProperties(props);
            if (ControlTraceW(session_, nullptr, &props.header, EVENT_TRACE_CONTROL_STOP) == ERROR_SUCCESS)
                lost_ = props.header.EventsLost + props.header.RealTimeBuffersLost;
            session_ = 0;
        }
        if (thread_.joinable()) thread_.join();
        if (trace_) {
            CloseTrace(trace_);
            trace_ = 0;
        }
    }

private:
    Queue* queue_ = nullptr;
    TRACEHANDLE session_ = 0;
    TRACEHANDLE trace_ = 0;
    std::thread thread_;
    uint64_t lost_ = 0;

    static VOID WINAPI OnEvent(PEVENT_RECORD rec)
    {
        if (!IsEqualGUID(rec->EventHeader.ProviderId, kKernelProcess)) return;
        auto* self = static_cast<EtwSource*>(rec->UserContext);
        const USHORT id = rec->EventHeader.EventDescriptor.Id;
        if (id != 1 && id != 2) return;  // 1 ProcessStart, 2 ProcessStop
        RawEvent e;
        e.observed = NowFileTime();
        uint32_t pid = 0;
        if (!Read(rec, L"ProcessID", pid)) return;
        e.pid = pid;
        FILETIME created{};
        if (Read(rec, L"CreateTime", created)) e.created = ToU64(created);
        std::wstring image;
        if (ReadString(rec, L"ImageName", image)) {
            e.path = DevicePathToDos(image);
            e.name = BaseName(e.path);
        }
        if (id == 1) {
            e.kind = RawEvent::Kind::Start;
            uint32_t ppid = 0;
            if (Read(rec, L"ParentProcessID", ppid)) e.ppid = ppid;
        } else {
            e.kind = RawEvent::Kind::End;
            FILETIME exited{};
            if (Read(rec, L"ExitTime", exited) && ToU64(exited) != 0) {
                e.exited = ToU64(exited);
                e.exitExact = true;
            } else {
                e.exited = static_cast<uint64_t>(rec->EventHeader.TimeStamp.QuadPart);  // system time (ClientContext 2)
            }
            uint32_t code = 0;
            if (Read(rec, L"ExitCode", code)) {
                e.hasExitCode = true;
                e.exitCode = code;
            }
        }
        self->queue_->Push(std::move(e));
    }
};

}  // namespace

std::unique_ptr<Source> MakeEtwSource()
{
    return std::make_unique<EtwSource>();
}

}  // namespace watcher
