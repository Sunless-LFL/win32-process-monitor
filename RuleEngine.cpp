// The original single-rule interface, kept for compatibility and for the
// rule checks in test_rules.cpp. It evaluates the built-in default RuleSet.
#include "RuleEngine.h"

#include <iostream>

#include "Rules.h"

RuleEngine::RuleEngine()
{
}

bool RuleEngine::EqualsI(const std::wstring& a, const std::wstring& b)
{
    return watcher::EqualsI(a, b);
}

bool RuleEngine::InListI(const std::wstring& value, const std::vector<std::wstring>& list)
{
    return watcher::InListI(value, list);
}

bool RuleEngine::Evaluate(const ProcessEvent& event) const
{
    static const watcher::RuleSet rules = watcher::RuleSet::Default();
    watcher::ProcessView view{event.name, event.path, {}, -1};
    if (!event.parentName.empty()) view.ancestors.push_back(event.parentName);
    const auto matches = rules.Evaluate(view);
    if (matches.empty()) return false;
    std::wcout << L"[ALERT][HIGH] PDF reader spawned suspicious child process\n"
               << L"  Parent: " << event.parentName << L"\n"
               << L"  Child : " << event.name << L"\n"
               << L"  Path  : " << event.path << L"\n"
               << std::endl;
    return true;
}
