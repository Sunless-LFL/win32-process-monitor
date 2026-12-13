#pragma once

#include <string>
#include <vector>
struct ProcessEvent {
    std::wstring name, parentName, path;
};

class RuleEngine
{
public:
    RuleEngine();
    // Prints an alert and returns true when the event matches a rule.
    bool Evaluate(const ProcessEvent& event) const;

    static bool EqualsI(const std::wstring& a, const std::wstring& b);
    static bool InListI(const std::wstring& value, const std::vector<std::wstring>& list);
};
