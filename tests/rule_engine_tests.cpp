// Unit tests for RuleEngine (no Win32 process access needed).
// Build: see CMakeLists.txt (target rule_engine_tests) or the README.
#include "../RuleEngine.h"
#include <cstdio>

static int failures = 0;

static void Check(bool condition, const char* name)
{
    std::printf("%s  %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition) failures++;
}

static ProcessEvent MakeEvent(const wchar_t* parent, const wchar_t* child)
{
    ProcessEvent e;
    e.pid = 200;
    e.parentPid = 100;
    e.parentName = parent;
    e.name = child;
    e.path = L"C:\\Windows\\System32\\test.exe";
    return e;
}

int main()
{
    RuleEngine rules;

    Check(rules.Evaluate(MakeEvent(L"AcroRd32.exe", L"powershell.exe")), "PDF reader -> powershell raises an alert");
    Check(rules.Evaluate(MakeEvent(L"SumatraPDF.exe", L"cmd.exe")), "SumatraPDF -> cmd raises an alert");
    Check(rules.Evaluate(MakeEvent(L"acrord32.EXE", L"MSHTA.exe")), "names are compared case-insensitively");
    Check(!rules.Evaluate(MakeEvent(L"explorer.exe", L"cmd.exe")), "explorer -> cmd is not an alert");
    Check(!rules.Evaluate(MakeEvent(L"AcroRd32.exe", L"notepad.exe")), "PDF reader -> notepad is not an alert");
    Check(!rules.Evaluate(MakeEvent(L"", L"cmd.exe")), "unknown (exited) parent is not an alert");
    Check(RuleEngine::EqualsI(L"Cmd.EXE", L"cmd.exe"), "EqualsI ignores case");
    Check(!RuleEngine::EqualsI(L"cmd.exe", L"cmd.ex"), "EqualsI rejects different lengths");

    std::printf("\n%d failure(s)\n", failures);
    return failures == 0 ? 0 : 1;
}
