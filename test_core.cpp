// Portable tests for the rules file, process identity, ancestry, JSON output
// and the bounded queue. Synthetic data only: no process is started or read.
// test_rules.cpp keeps the original rule checks unchanged.
#include <chrono>
#include <cstdio>
#include <string>

#include "EventQueue.h"
#include "Json.h"
#include "ProcessTable.h"
#include "Rules.h"

using namespace watcher;

static int failures = 0;
static int checks = 0;

static void Expect(bool condition, const char* name)
{
    ++checks;
    std::printf("%s  %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition) ++failures;
}

static bool Throws(const std::string& text, int line)
{
    try {
        RuleSet::Parse(text);
    } catch (const RuleError& e) {
        return e.line == line;
    }
    return false;
}

static const uint64_t T0 = 134100000000000000ULL;  // 2025-12-08, in FILETIME units
static const uint64_t S = 10000000ULL;             // one second

static void Rules()
{
    const RuleSet def = RuleSet::Default();
    Expect(def.rules().size() == 1 && def.rules()[0].parents.size() == 7 && def.rules()[0].children.size() == 8,
           "default rule keeps 7 readers and 8 shells (56 pairs)");
    Expect(def.Evaluate({L"CMD.EXE", L"", {L"sumatrapdf.exe"}, -1}).size() == 1, "default rule matches case-insensitively");
    Expect(def.Evaluate({L"cmd.exe", L"", {L"explorer.exe", L"SumatraPDF.exe"}, -1}).empty(),
           "default rule looks at the direct parent only");

    const RuleSet set = RuleSet::Parse(
        "\xEF\xBB\xBF# office documents\n"
        "rule office_script MEDIUM\n"
        "  description Office application started a script host\n"
        "  ancestor WINWORD.EXE excel.exe   # anywhere up the chain\n"
        "  child wscript.exe cscript.exe\n"
        "rule unsigned_temp LOW\n"
        "  path_contains \\Temp\\ \\Downloads\\\n"
        "  unsigned\n");
    Expect(set.rules().size() == 2 && set.needsSignature(), "rules file parses with BOM and comments");
    auto m = set.Evaluate({L"wscript.exe", L"", {L"cmd.exe", L"WinWord.exe"}, -1});
    Expect(m.size() == 1 && m[0].rule->id == "office_script" && m[0].reason.find("2 up") != std::string::npos,
           "ancestor condition reports how far up it matched");
    Expect(set.Evaluate({L"x.exe", L"C:\\Users\\u\\AppData\\Local\\Temp\\x.exe", {}, 0}).size() == 1,
           "unsigned image in a temp path matches");
    Expect(set.Evaluate({L"x.exe", L"C:\\Users\\u\\AppData\\Local\\Temp\\x.exe", {}, -1}).empty(),
           "an unchecked signature is not treated as unsigned");
    Expect(set.Evaluate({L"x.exe", L"C:\\Users\\u\\AppData\\Local\\Temp\\x.exe", {}, 1}).empty(),
           "a valid signature does not match the unsigned rule");

    Expect(Throws("child cmd.exe\n", 1), "statement before any rule is rejected with its line");
    Expect(Throws("rule a HIGH\nchild x\nrule a LOW\nchild y\n", 3), "duplicate rule id is rejected");
    Expect(Throws("rule Bad HIGH\nchild x\n", 1), "rule id outside the exchange pattern is rejected");
    Expect(Throws("rule a SEVERE\nchild x\n", 1), "unknown severity is rejected");
    Expect(Throws("rule a HIGH\n  childs x\n", 2), "unknown statement is rejected");
    Expect(Throws("rule a HIGH\n  parent x\n", 1), "a rule on ancestry alone is rejected");
    Expect(Throws("# nothing\n", 1), "an empty rules file is rejected");
}

static void Identity()
{
    ProcessTable t("boot-7");
    const Instance* explorer = t.Start(100, 4, T0, T0, L"explorer.exe", L"", true);
    const Instance* reader = t.Start(200, 100, T0 + 10 * S, T0 + 10 * S, L"SumatraPDF.exe", L"", false);
    const Instance* shell = t.Start(300, 200, T0 + 11 * S, T0 + 12 * S, L"cmd.exe", L"", false);
    Expect(explorer && reader && shell, "starts are recorded");
    Expect(shell->id == "boot-7.300." + std::to_string(T0 + 11 * S), "instance id is boot, PID and creation time");
    Expect(shell->parentLink == ParentLink::Resolved && shell->parentId == reader->id, "parent resolves to the live reader");
    auto chain = t.Ancestry(*shell);
    Expect(chain.size() == 2 && chain[0]->name == L"SumatraPDF.exe" && chain[1]->name == L"explorer.exe",
           "ancestry runs nearest first");
    Expect(t.Start(300, 200, T0 + 11 * S, T0 + 14 * S, L"cmd.exe", L"", false) == nullptr,
           "the same instance seen again is not a new start");

    // The reader exits, its PID is reused, then a late-discovered child of the old reader appears.
    const Instance* ended = t.End(200, T0 + 10 * S, T0 + 20 * S, true, true, 0);
    Expect(ended && ended->exited == T0 + 20 * S && ended->exitExact, "exit time and exactness are kept");
    t.Start(200, 100, T0 + 30 * S, T0 + 30 * S, L"notepad.exe", L"", false);
    const Instance* late = t.Start(400, 200, T0 + 15 * S, T0 + 31 * S, L"powershell.exe", L"", false);
    Expect(late->parentLink == ParentLink::Resolved && t.Find(late->parentId)->name == L"SumatraPDF.exe",
           "a child created before the reuse links to the old reader, not the new PID owner");
    const Instance* orphan = t.Start(500, 200, T0 + 25 * S, T0 + 32 * S, L"cmd.exe", L"", false);
    Expect(orphan->parentLink == ParentLink::PidReused && orphan->parentId.empty(),
           "a child created between exit and reuse is not linked (pid_reused)");
    const Instance* lost = t.Start(600, 999, T0 + 33 * S, T0 + 33 * S, L"cmd.exe", L"", false);
    Expect(lost->parentLink == ParentLink::NotObserved, "an unknown parent PID is not_observed");
    const Instance* self = t.Start(700, 700, T0 + 34 * S, T0 + 34 * S, L"odd.exe", L"", false);
    Expect(self->parentLink == ParentLink::None, "a process naming itself as parent links nothing");

    // Missed exit: the PID shows up with a new creation time.
    const Instance* again = t.Start(300, 200, T0 + 40 * S, T0 + 40 * S, L"cmd.exe", L"", false);
    Expect(again && again->id != shell->id && t.Find(shell->id)->exited == T0 + 40 * S &&
               !t.Find(shell->id)->exitExact,
           "PID reuse with a missed exit closes the old instance as inexact");

    // Unknown creation time: identity falls back to an observation sequence.
    const Instance* blind = t.Start(800, 100, 0, T0 + 50 * S, L"protected.exe", L"", false);
    Expect(blind && blind->id == "boot-7.800.o1", "unknown creation time gets an observation id");
    Expect(t.Start(800, 100, 0, T0 + 52 * S, L"protected.exe", L"", false) == nullptr,
           "unknown-time instance is matched by name on the next snapshot");
    Expect(t.End(800, 0, T0 + 55 * S, false) != nullptr && t.Live(800) == nullptr, "inexact end closes it");
    Expect(t.End(800, 0, T0 + 56 * S, false) == nullptr, "a second end is ignored");
    Expect(t.End(100, T0 + 1, T0 + 57 * S, true) == nullptr, "an end for a different creation time is ignored");

    ProcessTable small("b", 2);
    for (uint32_t pid = 1; pid <= 10; ++pid) {
        small.Start(pid, 0, T0 + pid, T0 + pid, L"x.exe", L"", false);
        small.End(pid, T0 + pid, T0 + pid + 1, true);
    }
    Expect(small.retained() == 2 && small.liveCount() == 0, "exited history is bounded");
}

static void Output()
{
    Expect(FileTimeToIso(116444736000000000ULL) == "1970-01-01T00:00:00.0000000Z", "epoch formats");
    Expect(FileTimeToIso(116444736000000000ULL + 951782400ULL * S + 1234567) == "2000-02-29T00:00:00.1234567Z",
           "leap day and seven fractional digits");
    Expect(FileTimeToIso(0).empty() && FileTimeToIso(5).empty(), "zero and pre-1970 times are empty");
    const std::string line = JsonLine().str("name", std::wstring(L"a\"b\\c\n\x01")).num("pid", 7).null("x").done();
    Expect(line == "{\"name\":\"a\\\"b\\\\c\\n\\u0001\",\"pid\":7,\"x\":null}", "JSON escaping");
    Expect(Narrow(Widen("caf\xC3\xA9 \xF0\x9F\x94\x8D")) == "caf\xC3\xA9 \xF0\x9F\x94\x8D", "UTF-8 round trip");
    Expect(Narrow(Widen("\xC3")) == "\xEF\xBF\xBD" && Narrow(Widen("\xC0\x80")) == "\xEF\xBF\xBD\xEF\xBF\xBD",
           "truncated and overlong UTF-8 become U+FFFD");
}

static void Queue()
{
    EventQueue<int> q(3);
    for (int i = 0; i < 5; ++i) q.Push(i);
    Expect(q.dropped() == 2 && q.highWater() == 3, "full queue drops and counts");
    auto got = q.PopAll(std::chrono::milliseconds(0));
    Expect(got.size() == 3 && got[0] == 0 && got[2] == 2, "PopAll returns items in order");
    Expect(q.PopAll(std::chrono::milliseconds(1)).empty(), "empty queue times out");
}

int main()
{
    Rules();
    Identity();
    Output();
    Queue();
    std::printf("\n%d check(s), %d failure(s)\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
