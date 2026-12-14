#include "Rules.h"

#include <cwctype>
#include <set>
#include <sstream>

namespace watcher {

RuleError::RuleError(int l, const std::string& message)
    : std::runtime_error("line " + std::to_string(l) + ": " + message), line(l) {}

bool EqualsI(const std::wstring& a, const std::wstring& b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::towlower(a[i]) != std::towlower(b[i])) return false;
    return true;
}

bool InListI(const std::wstring& value, const std::vector<std::wstring>& list)
{
    for (const auto& x : list)
        if (EqualsI(value, x)) return true;
    return false;
}

bool ContainsI(const std::wstring& haystack, const std::wstring& needle)
{
    if (needle.empty()) return true;
    if (needle.size() > haystack.size()) return false;
    for (size_t i = 0; i + needle.size() <= haystack.size(); ++i)
        if (EqualsI(haystack.substr(i, needle.size()), needle)) return true;
    return false;
}

static void AppendCodePoint(std::wstring& out, unsigned long cp)
{
    if (sizeof(wchar_t) == 2 && cp > 0xFFFF) {
        cp -= 0x10000;
        out.push_back(static_cast<wchar_t>(0xD800 + (cp >> 10)));
        out.push_back(static_cast<wchar_t>(0xDC00 + (cp & 0x3FF)));
    } else {
        out.push_back(static_cast<wchar_t>(cp));
    }
}

std::wstring Widen(const std::string& s)
{
    std::wstring out;
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        int n = c < 0x80 ? 0 : (c >> 5) == 6 ? 1 : (c >> 4) == 14 ? 2 : (c >> 3) == 30 ? 3 : -1;
        unsigned long cp = n == 0 ? c : n == 1 ? (c & 0x1F) : n == 2 ? (c & 0x0F) : (c & 0x07);
        bool ok = n >= 0;
        for (int k = 1; ok && k <= n; ++k) {
            if (i + k >= s.size()) { ok = false; break; }
            const unsigned char d = static_cast<unsigned char>(s[i + k]);
            if ((d & 0xC0) != 0x80) { ok = false; break; }
            cp = (cp << 6) | (d & 0x3F);
        }
        static const unsigned long minimum[] = {0, 0x80, 0x800, 0x10000};
        if (ok && (cp < minimum[n > 0 ? n : 0] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))) ok = false;
        if (!ok) {
            out.push_back(static_cast<wchar_t>(0xFFFD));
            ++i;
            continue;
        }
        AppendCodePoint(out, cp);
        i += n + 1;
    }
    return out;
}

std::string Narrow(const std::wstring& w)
{
    std::string out;
    for (size_t i = 0; i < w.size(); ++i) {
        unsigned long cp = static_cast<unsigned long>(w[i]);
        if (sizeof(wchar_t) == 2 && cp >= 0xD800 && cp <= 0xDBFF && i + 1 < w.size() &&
            static_cast<unsigned long>(w[i + 1]) >= 0xDC00 && static_cast<unsigned long>(w[i + 1]) <= 0xDFFF) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (static_cast<unsigned long>(w[i + 1]) - 0xDC00);
            ++i;
        } else if (cp >= 0xD800 && cp <= 0xDFFF) {
            cp = 0xFFFD;
        }
        if (cp > 0x10FFFF) cp = 0xFFFD;
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}

RuleSet RuleSet::Default()
{
    Rule r;
    r.id = "reader_spawns_shell";
    r.severity = "HIGH";
    r.description = "PDF reader spawned suspicious child process";
    r.parents = {L"AcroRd32.exe", L"Acrobat.exe", L"SumatraPDF.exe", L"FoxitPDFReader.exe",
                 L"FoxitReader.exe", L"msedge.exe", L"chrome.exe"};
    r.children = {L"cmd.exe", L"powershell.exe", L"pwsh.exe", L"wscript.exe", L"cscript.exe",
                  L"mshta.exe", L"rundll32.exe", L"regsvr32.exe"};
    RuleSet set;
    set.rules_.push_back(r);
    return set;
}

static bool ValidId(const std::string& id)
{
    if (id.empty() || id.size() > 96) return false;
    for (size_t i = 0; i < id.size(); ++i) {
        const char c = id[i];
        const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (!(alnum || (i > 0 && (c == '.' || c == '_' || c == '-')))) return false;
    }
    return true;
}

static void Finish(const Rule& r)
{
    if (r.parents.empty() && r.ancestors.empty() && r.children.empty() && r.pathContains.empty() && !r.requireUnsigned)
        throw RuleError(r.line, "rule '" + r.id + "' has no condition");
    if (r.children.empty() && r.pathContains.empty() && !r.requireUnsigned)
        throw RuleError(r.line, "rule '" + r.id + "' needs child, path_contains or unsigned: "
                                "a rule on ancestry alone would match every descendant");
}

RuleSet RuleSet::Parse(const std::string& text)
{
    RuleSet set;
    std::set<std::string> ids;
    std::istringstream in(text);
    std::string raw;
    int number = 0;
    Rule* current = nullptr;
    while (std::getline(in, raw)) {
        ++number;
        if (number == 1 && raw.size() >= 3 && raw.compare(0, 3, "\xEF\xBB\xBF") == 0) raw.erase(0, 3);
        const auto hash = raw.find('#');
        if (hash != std::string::npos) raw.erase(hash);
        std::istringstream words(raw);
        std::string keyword;
        if (!(words >> keyword)) continue;
        std::vector<std::string> args;
        for (std::string w; words >> w;) args.push_back(w);

        if (keyword == "rule") {
            if (current) Finish(*current);
            if (args.size() != 2) throw RuleError(number, "expected: rule <id> <severity>");
            if (!ValidId(args[0])) throw RuleError(number, "rule id must match [a-z0-9][a-z0-9._-]{0,95}");
            if (!ids.insert(args[0]).second) throw RuleError(number, "duplicate rule id '" + args[0] + "'");
            if (args[1] != "LOW" && args[1] != "MEDIUM" && args[1] != "HIGH" && args[1] != "CRITICAL")
                throw RuleError(number, "severity must be LOW, MEDIUM, HIGH or CRITICAL");
            set.rules_.push_back(Rule{});
            current = &set.rules_.back();
            current->id = args[0];
            current->severity = args[1];
            current->line = number;
            continue;
        }
        if (!current) throw RuleError(number, "'" + keyword + "' before the first rule");
        if (keyword == "description") {
            std::string d;
            for (const auto& a : args) d += (d.empty() ? "" : " ") + a;
            current->description = d;
            continue;
        }
        if (keyword == "unsigned") {
            if (!args.empty()) throw RuleError(number, "'unsigned' takes no value");
            current->requireUnsigned = true;
            continue;
        }
        std::vector<std::wstring>* target =
            keyword == "parent" ? &current->parents : keyword == "ancestor" ? &current->ancestors
            : keyword == "child" ? &current->children : keyword == "path_contains" ? &current->pathContains : nullptr;
        if (!target) throw RuleError(number, "unknown statement '" + keyword + "'");
        if (args.empty()) throw RuleError(number, "'" + keyword + "' needs at least one value");
        for (const auto& a : args) target->push_back(Widen(a));
    }
    if (current) Finish(*current);
    if (set.rules_.empty()) throw RuleError(number, "no rules");
    return set;
}

bool RuleSet::needsSignature() const
{
    for (const auto& r : rules_)
        if (r.requireUnsigned) return true;
    return false;
}

std::vector<Match> RuleSet::Evaluate(const ProcessView& p) const
{
    std::vector<Match> out;
    for (const auto& r : rules_) {
        std::vector<std::string> why;
        if (!r.children.empty()) {
            if (!InListI(p.name, r.children)) continue;
            why.push_back("image " + Narrow(p.name));
        }
        if (!r.parents.empty()) {
            if (p.ancestors.empty() || !InListI(p.ancestors.front(), r.parents)) continue;
            why.push_back("parent " + Narrow(p.ancestors.front()));
        }
        if (!r.ancestors.empty()) {
            bool hit = false;
            for (size_t i = 0; i < p.ancestors.size() && !hit; ++i) {
                if (InListI(p.ancestors[i], r.ancestors)) {
                    hit = true;
                    why.push_back("ancestor " + Narrow(p.ancestors[i]) + " (" + std::to_string(i + 1) + " up)");
                }
            }
            if (!hit) continue;
        }
        if (!r.pathContains.empty()) {
            bool hit = false;
            for (const auto& needle : r.pathContains) {
                if (ContainsI(p.path, needle)) {
                    hit = true;
                    why.push_back("path contains " + Narrow(needle));
                    break;
                }
            }
            if (!hit) continue;
        }
        if (r.requireUnsigned) {
            if (p.signature != 0) continue;  // unknown is not evidence of unsigned
            why.push_back("signature not valid");
        }
        std::string reason;
        for (const auto& w : why) reason += (reason.empty() ? "" : "; ") + w;
        out.push_back(Match{&r, reason});
    }
    return out;
}

}  // namespace watcher
