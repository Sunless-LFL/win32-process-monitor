// Rule tests with synthetic events: no process is started or inspected.
#include "RuleEngine.h"
#include <cstdio>
#include <iostream>
#include <sstream>

static int failures = 0;

static void Check(bool condition, const char* name)
{
    std::printf("%s  %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition) failures++;
}

int main()
{
    std::wostringstream out;
    auto original = std::wcout.rdbuf(out.rdbuf());
    RuleEngine rules;

    Check(rules.Evaluate({L"powershell.exe", L"AcroRd32.exe", L""}), "PDF reader -> powershell raises an alert");
    Check(rules.Evaluate({L"cmd.exe", L"SumatraPDF.exe", L""}), "SumatraPDF -> cmd raises an alert");
    Check(rules.Evaluate({L"MSHTA.exe", L"acrord32.EXE", L""}), "names are compared case-insensitively");
    Check(!rules.Evaluate({L"cmd.exe", L"explorer.exe", L""}), "explorer -> cmd is quiet");
    Check(!rules.Evaluate({L"notepad.exe", L"AcroRd32.exe", L""}), "PDF reader -> notepad is quiet");
    Check(!rules.Evaluate({L"cmd.exe", L"", L""}), "unknown (exited) parent is quiet");
    Check(!rules.Evaluate({L"cmd.ex", L"Acrobat.exe", L""}), "a prefix of a listed name does not match");

    std::wcout.rdbuf(original);
    const std::wstring text = out.str();
    Check(text.find(L"[ALERT][HIGH]") != std::wstring::npos, "alert text is printed");
    Check(text.find(L"explorer.exe") == std::wstring::npos, "quiet events print nothing");

    std::printf("\n%d failure(s)\n", failures);
    return failures == 0 ? 0 : 1;
}
