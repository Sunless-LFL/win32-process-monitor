// THE WATCHER: Win32 process monitor.
//
// One consumer thread takes RawEvents from a bounded queue, keeps the process
// table, evaluates rules and writes console lines and (optionally) JSON lines.
// It observes and reports only: it never terminates, suspends or blocks a process.
#include <windows.h>
#include <psapi.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include "ImageIdentity.h"
#include "Json.h"
#include "ProcessTable.h"
#include "Rules.h"
#include "Telemetry.h"

using namespace watcher;

namespace {

const char kVersion[] = "0.2.0";
std::atomic<bool> g_stop{false};

BOOL WINAPI OnConsoleSignal(DWORD)
{
    g_stop = true;
    return TRUE;
}

struct Options {
    bool once = false, quiet = false, hash = false, signature = false, help = false;
    std::string source = "auto";
    unsigned intervalMs = 2000;
    unsigned durationS = 0;
    uint64_t maxHashMb = 64;
    std::wstring rules, exportPath;
};

const char kUsage[] =
    "usage: monitor [options]\n"
    "  --once               print the running processes and exit\n"
    "  --source S           auto (default), etw or snapshot\n"
    "  --interval MS        snapshot interval, 250-60000 ms (default 2000)\n"
    "  --duration S         stop after S seconds (default: until Ctrl+C)\n"
    "  --rules FILE         rules file (default: the built-in reader rule)\n"
    "  --export FILE        write JSON lines to FILE; refuses to overwrite\n"
    "  --hash               SHA-256 of each new image (cached per file version)\n"
    "  --signature          Authenticode or catalog signature, offline\n"
    "  --max-hash-mb N      skip hashing images larger than N MiB (default 64)\n"
    "  --quiet              print alerts and errors only\n";

bool ParseNumber(const char* s, uint64_t lo, uint64_t hi, uint64_t& out)
{
    char* end = nullptr;
    const unsigned long long v = std::strtoull(s, &end, 10);
    if (!end || *end || v < lo || v > hi) return false;
    out = v;
    return true;
}

bool Parse(int argc, wchar_t** argv, Options& o, std::string& error)
{
    for (int i = 1; i < argc; ++i) {
        const std::string a = Narrow(argv[i]);
        auto next = [&](std::string& v) {
            if (i + 1 >= argc) return false;
            v = Narrow(argv[++i]);
            return true;
        };
        std::string v;
        uint64_t n = 0;
        if (a == "--once") o.once = true;
        else if (a == "--quiet") o.quiet = true;
        else if (a == "--hash") o.hash = true;
        else if (a == "--signature") o.signature = true;
        else if (a == "--help" || a == "-h") o.help = true;
        else if (a == "--source" && next(v) && (v == "auto" || v == "etw" || v == "snapshot")) o.source = v;
        else if (a == "--interval" && next(v) && ParseNumber(v.c_str(), 250, 60000, n)) o.intervalMs = static_cast<unsigned>(n);
        else if (a == "--duration" && next(v) && ParseNumber(v.c_str(), 1, 31536000, n)) o.durationS = static_cast<unsigned>(n);
        else if (a == "--max-hash-mb" && next(v) && ParseNumber(v.c_str(), 1, 4096, n)) o.maxHashMb = n;
        else if (a == "--rules" && i + 1 < argc) o.rules = argv[++i];
        else if (a == "--export" && i + 1 < argc) o.exportPath = argv[++i];
        else {
            error = "invalid or incomplete option: " + a;
            return false;
        }
    }
    return true;
}

class Output {
public:
    bool Open(const std::wstring& path, std::string& error)
    {
        if (path.empty()) return true;
        file_ = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file_ != INVALID_HANDLE_VALUE) return true;
        const DWORD e = GetLastError();
        error = e == ERROR_FILE_EXISTS ? "E_EXISTS: the export file already exists"
              : e == ERROR_ACCESS_DENIED ? "E_PERMISSION: cannot create the export file"
              : e == ERROR_PATH_NOT_FOUND ? "E_NOT_FOUND: the export folder does not exist"
              : "E_IO: cannot create the export file";
        return false;
    }
    bool enabled() const { return file_ != INVALID_HANDLE_VALUE; }
    uint64_t Line(JsonLine& line)
    {
        if (!enabled()) return 0;
        buffer_ += line.num("seq", ++seq_).done();
        buffer_ += "\n";
        return seq_;
    }
    void Flush()
    {
        if (!enabled() || buffer_.empty()) return;
        DWORD written = 0;
        if (!WriteFile(file_, buffer_.data(), static_cast<DWORD>(buffer_.size()), &written, nullptr) ||
            written != buffer_.size())
            failed_ = true;
        buffer_.clear();
    }
    bool failed() const { return failed_; }
    ~Output()
    {
        Flush();
        if (enabled()) CloseHandle(file_);
    }

private:
    HANDLE file_ = INVALID_HANDLE_VALUE;
    std::string buffer_;
    uint64_t seq_ = 0;
    bool failed_ = false;
};

// Reads a small text file (at most 1 MiB). ok is false if it cannot be read.
std::string ReadFileUtf8(const std::wstring& path, bool& ok)
{
    ok = false;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return "";
    LARGE_INTEGER size{};
    std::string text;
    if (GetFileSizeEx(f, &size) && size.QuadPart <= (1 << 20)) {
        text.resize(static_cast<size_t>(size.QuadPart));
        DWORD got = 0;
        ok = text.empty() || (ReadFile(f, text.data(), static_cast<DWORD>(text.size()), &got, nullptr) && got == text.size());
    }
    CloseHandle(f);
    return text;
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    Options opt;
    std::string error;
    if (!Parse(argc, argv, opt, error)) {
        std::cerr << error << "\n" << kUsage;
        return 2;
    }
    if (opt.help) {
        std::cout << kUsage;
        return 0;
    }

    RuleSet rules = RuleSet::Default();
    if (!opt.rules.empty()) {
        bool ok = false;
        const std::string text = ReadFileUtf8(opt.rules, ok);
        if (!ok || text.empty()) {
            std::cerr << "E_NOT_FOUND: cannot read the rules file\n";
            return 2;
        }
        try {
            rules = RuleSet::Parse(text);
        } catch (const RuleError& e) {
            std::cerr << "E_FORMAT: rules file " << e.what() << "\n";
            return 2;
        }
    }
    if (rules.needsSignature()) opt.signature = true;

    Output out;
    if (!out.Open(opt.exportPath, error)) {
        std::cerr << error << "\n";
        return 2;
    }

    std::string bootBasis;
    const std::string bootId = BootId(bootBasis);
    ProcessTable table(bootId);
    ImageIdentity identity(opt.hash, opt.signature, opt.maxHashMb * 1024 * 1024);
    Queue queue(65536);

    std::unique_ptr<Source> source;
    std::string reason;
    const uint64_t started = NowFileTime();
    if (opt.once) {
        if (!SnapshotOnce(queue, UINT64_MAX)) std::cerr << "Snapshot incomplete\n";
    } else {
        if (opt.source != "snapshot") {
            source = MakeEtwSource();
            if (!source->Start(queue, reason)) {
                if (opt.source == "etw") {
                    std::cerr << "E_PERMISSION: ETW session unavailable (" << reason
                              << "); run elevated or use --source snapshot\n";
                    return 2;
                }
                source.reset();
            }
        }
        if (!source) {
            source = MakeSnapshotSource(opt.intervalMs);
            std::string r2;
            if (!source->Start(queue, r2)) {
                std::cerr << "Initial snapshot failed (" << r2 << ")\n";
                return 1;
            }
        }
        SetConsoleCtrlHandler(OnConsoleSignal, TRUE);
    }
    const char* sourceName = opt.once ? "snapshot" : source->name();
    if (!opt.quiet && !opt.once)
        std::wcerr << L"[watcher] source=" << Widen(sourceName).c_str()
                   << (reason.empty() || std::string(sourceName) == "etw" ? L"" : L" (ETW unavailable: " + Widen(reason) + L")")
                   << std::endl;

    {
        JsonLine s;
        s.str("format", std::string("sunless.watcher")).num("version", 1).str("type", std::string("session"))
            .time("time", started).str("tool", std::string("win32-process-monitor ") + kVersion)
            .str("host", HostName()).str("boot_id", bootId).str("boot_id_basis", bootBasis)
            .str("source", std::string(sourceName)).num("interval_ms", std::string(sourceName) == "snapshot" ? opt.intervalMs : 0)
            .boolean("hash", opt.hash).boolean("signature", opt.signature);
        std::string ids = "[";
        for (const auto& r : rules.rules()) ids += (ids.size() > 1 ? ",\"" : "\"") + JsonEscape(r.id) + "\"";
        s.raw("rules", ids + "]");
        if (!reason.empty() && std::string(sourceName) != "etw") s.str("fallback_reason", reason);
        out.Line(s);
    }

    uint64_t starts = 0, ends = 0, alerts = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(opt.durationS);
    for (;;) {
        auto batch = queue.PopAll(std::chrono::milliseconds(opt.once ? 0 : 250));
        for (auto& e : batch) {
            if (e.kind == RawEvent::Kind::Note) {
                JsonLine n;
                n.str("type", std::string("note")).time("time", e.observed).str("code", e.note);
                out.Line(n);
                continue;
            }
            if (e.kind == RawEvent::Kind::End) {
                const Instance* inst = table.End(e.pid, e.created, e.exited, e.exitExact, e.hasExitCode, e.exitCode);
                if (!inst) continue;
                ++ends;
                JsonLine l;
                l.str("type", std::string("process_end")).str("process_id", inst->id).num("pid", inst->pid)
                    .time("exited", inst->exited).str("time_quality", std::string(inst->exitExact ? "exact" : "observed"));
                if (inst->hasExitCode) l.num("exit_code", inst->exitCode);
                if (inst->created && inst->exitExact && inst->exited >= inst->created)
                    l.num("lifetime_ms", (inst->exited - inst->created) / 10000);
                out.Line(l);
                continue;
            }
            if (e.name.empty() && !e.path.empty()) e.name = BaseName(e.path);
            const Instance* inst = table.Start(e.pid, e.ppid, e.created, e.observed, e.name, e.path, e.baseline);
            if (!inst) continue;
            ++starts;
            const ImageInfo img = identity.Lookup(inst->path);
            const auto chain = table.Ancestry(*inst);
            JsonLine l;
            l.str("type", std::string("process_start")).str("process_id", inst->id).num("pid", inst->pid)
                .num("ppid", inst->ppid);
            if (inst->parentId.empty()) l.null("parent_id"); else l.str("parent_id", inst->parentId);
            l.str("parent_link", std::string(ToString(inst->parentLink))).time("created", inst->created)
                .str("time_quality", std::string(inst->created ? "exact" : "observed")).time("observed", inst->observed)
                .boolean("baseline", inst->baseline).str("name", inst->name).str("path", inst->path);
            if (identity.hashing()) {
                l.str("hash_status", img.hashStatus);
                if (!img.sha256.empty()) l.str("sha256", img.sha256);
            }
            if (identity.signing()) {
                l.str("signature", img.signature);
                if (!img.signatureKind.empty()) l.str("signature_kind", img.signatureKind);
                if (!img.signer.empty()) l.str("signer", img.signer);
            }
            out.Line(l);
            if (!opt.quiet) {
                std::wcout << (inst->baseline ? L"[baseline] " : L"[new] ") << inst->pid << L" " << inst->name
                           << L" parent=" << inst->ppid << L" path=" << inst->path << std::endl;
            }
            if (inst->baseline) continue;

            ProcessView view{inst->name, inst->path, {}, -1};
            for (const Instance* a : chain) view.ancestors.push_back(a->name);
            if (img.signature == "valid") view.signature = 1;
            else if (img.signature == "unsigned" || img.signature == "invalid" || img.signature == "untrusted")
                view.signature = 0;
            for (const Match& m : rules.Evaluate(view)) {
                ++alerts;
                std::wstring lineage;
                for (auto it = chain.rbegin(); it != chain.rend(); ++it) lineage += (*it)->name + L" > ";
                lineage += inst->name;
                std::wcout << L"[ALERT][" << Widen(m.rule->severity) << L"] " << Widen(m.rule->description) << L"\n"
                           << L"  Parent: " << (chain.empty() ? L"" : chain.front()->name) << L"\n"
                           << L"  Child : " << inst->name << L"\n"
                           << L"  Path  : " << inst->path << L"\n"
                           << L"  Chain : " << lineage << L"\n"
                           << L"  Rule  : " << Widen(m.rule->id) << L" (" << Widen(m.reason) << L")\n"
                           << std::endl;
                JsonLine a;
                std::string names = "[", ids = "[";
                for (const Instance* p : chain) {
                    names += (names.size() > 1 ? "," : "") + std::string("\"") + JsonEscape(Narrow(p->name)) + "\"";
                    ids += (ids.size() > 1 ? "," : "") + std::string("\"") + JsonEscape(p->id) + "\"";
                }
                a.str("type", std::string("alert")).time("time", inst->created ? inst->created : inst->observed)
                    .str("rule", m.rule->id).str("severity", m.rule->severity).str("description", m.rule->description)
                    .str("assessment", std::string("detected")).str("process_id", inst->id)
                    .str("reason", m.reason).raw("ancestry", names + "]").raw("ancestry_ids", ids + "]");
                out.Line(a);
            }
        }
        out.Flush();
        if (opt.once) break;
        if (g_stop || (opt.durationS && std::chrono::steady_clock::now() >= deadline)) break;
    }

    uint64_t lost = 0;
    if (source) {
        source->Stop();
        lost = source->lost();
    }
    FILETIME c, x, k, u;
    uint64_t cpu100 = 0;
    if (GetProcessTimes(GetCurrentProcess(), &c, &x, &k, &u)) cpu100 = ToU64(k) + ToU64(u);
    PROCESS_MEMORY_COUNTERS mem{};
    GetProcessMemoryInfo(GetCurrentProcess(), &mem, sizeof(mem));
    const uint64_t ended = NowFileTime();
    JsonLine st;
    st.str("type", std::string("stats")).time("time", ended).num("duration_ms", (ended - started) / 10000)
        .num("cpu_ms", cpu100 / 10000).num("peak_working_set_bytes", mem.PeakWorkingSetSize)
        .num("starts", starts).num("ends", ends).num("alerts", alerts).num("queue_dropped", queue.dropped())
        .num("queue_high_water", queue.highWater()).num("source_events_lost", lost)
        .num("images_examined", identity.computed()).num("image_cache_hits", identity.cacheHits())
        .num("live_instances", table.liveCount()).num("retained_instances", table.retained());
    out.Line(st);
    out.Flush();
    if (!opt.quiet && !opt.once)
        std::wcerr << L"[watcher] cpu=" << cpu100 / 10000 << L"ms peak_ws=" << mem.PeakWorkingSetSize / 1024
                   << L"KiB starts=" << starts << L" ends=" << ends << L" alerts=" << alerts
                   << L" dropped=" << queue.dropped() << L" lost=" << lost << std::endl;
    if (out.failed()) {
        std::cerr << "E_IO: the export file could not be written completely\n";
        return 1;
    }
    return 0;
}
