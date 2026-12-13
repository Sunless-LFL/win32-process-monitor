#include "RuleEngine.h"
#include <iostream>
#include <sstream>

int main() {
    std::wostringstream out;
    auto original = std::wcout.rdbuf(out.rdbuf());
    RuleEngine rules;
    rules.Evaluate({L"cmd.exe", L"", L""});
    rules.Evaluate({L"editor.exe", L"Acrobat.exe", L""});
    bool quiet = out.str().empty();
    rules.Evaluate({L"CMD.exe", L"acrobat.EXE", L"fixture"});
    std::wcout.rdbuf(original);
    std::wcout << out.str();
    return quiet && out.str().find(L"[ALERT][HIGH]") != std::wstring::npos ? 0 : 1;
}
