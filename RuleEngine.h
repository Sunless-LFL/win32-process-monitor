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
    void Evaluate(const ProcessEvent& event);

private:
    static bool EqualsI(const std::wstring& a, const std::wstring& b);
    static bool InListI(const std::wstring& value, const std::vector<std::wstring>& list);
};
