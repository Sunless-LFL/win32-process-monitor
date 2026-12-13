#pragma once

#include <string>
#include <vector>
#include "headers.h"

class RuleEngine
{
public:
    RuleEngine();

    // Checks one process event against the rules.
    // Prints an alert and returns true when a rule matches.
    bool Evaluate(const ProcessEvent& event) const;

    static bool EqualsI(const std::wstring& a, const std::wstring& b);
    static bool InListI(const std::wstring& value, const std::vector<std::wstring>& list);

private:
    std::vector<std::wstring> pdfReaders;
    std::vector<std::wstring> suspiciousChildren;
};
