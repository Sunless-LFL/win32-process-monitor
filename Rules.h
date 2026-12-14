// Configurable process rules. Portable: no Windows headers, tested on Linux.
#pragma once

#include <stdexcept>
#include <string>
#include <vector>

namespace watcher {

// What a rule can see about one process instance.
struct ProcessView {
    std::wstring name;                    // image file name, e.g. cmd.exe
    std::wstring path;                    // full image path; may be empty
    std::vector<std::wstring> ancestors;  // names, nearest first (parent, grandparent, ...)
    int signature = -1;                   // -1 unknown, 0 not valid, 1 valid
};

struct Rule {
    std::string id;           // [a-z0-9][a-z0-9._-]{0,95}
    std::string severity;     // LOW, MEDIUM, HIGH or CRITICAL
    std::string description;  // one line, shown with the alert
    std::vector<std::wstring> parents;    // the direct parent is one of these
    std::vector<std::wstring> ancestors;  // some ancestor is one of these
    std::vector<std::wstring> children;   // the process itself is one of these
    std::vector<std::wstring> pathContains;
    bool requireUnsigned = false;         // signature checked and not valid
    int line = 0;
};

struct Match {
    const Rule* rule;
    std::string reason;  // which conditions matched, in words
};

class RuleError : public std::runtime_error {
public:
    RuleError(int line, const std::string& message);
    int line;
};

// Rules file format, one statement per line ('#' starts a comment):
//   rule <id> <LOW|MEDIUM|HIGH|CRITICAL>
//   description <text>
//   parent <name> [<name> ...]
//   ancestor <name> [<name> ...]
//   child <name> [<name> ...]
//   path_contains <text> [<text> ...]
//   unsigned
// Conditions of one rule must all hold; the names within one condition are
// alternatives. Names are compared without regard to case.
class RuleSet {
public:
    static RuleSet Default();  // rule 01: a document reader starting a shell or script host
    static RuleSet Parse(const std::string& utf8);
    std::vector<Match> Evaluate(const ProcessView& process) const;
    const std::vector<Rule>& rules() const { return rules_; }
    bool needsSignature() const;

private:
    std::vector<Rule> rules_;
};

bool EqualsI(const std::wstring& a, const std::wstring& b);
bool InListI(const std::wstring& value, const std::vector<std::wstring>& list);
bool ContainsI(const std::wstring& haystack, const std::wstring& needle);
std::wstring Widen(const std::string& utf8);    // invalid sequences become U+FFFD
std::string Narrow(const std::wstring& text);   // to UTF-8; lone surrogates become U+FFFD

}  // namespace watcher
