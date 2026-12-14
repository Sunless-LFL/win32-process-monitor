// Minimal JSON line writer and UTC time formatting. Portable, tested on Linux.
#pragma once

#include <cstdint>
#include <cstdio>
#include <string>

#include "Rules.h"

namespace watcher {

// FILETIME units (100 ns since 1601-01-01 UTC) to "YYYY-MM-DDTHH:MM:SS.fffffffZ".
// Seven fractional digits: the precision Windows records. Returns "" for 0.
inline std::string FileTimeToIso(uint64_t ft)
{
    if (ft == 0) return "";
    const uint64_t unix100 = ft - 116444736000000000ULL;  // 1601 -> 1970
    if (ft < 116444736000000000ULL) return "";
    const int64_t secs = static_cast<int64_t>(unix100 / 10000000ULL);
    const unsigned frac = static_cast<unsigned>(unix100 % 10000000ULL);
    int64_t days = secs / 86400;
    const int64_t rem = secs % 86400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    days += 719468;
    const int64_t era = days / 146097;
    const unsigned doe = static_cast<unsigned>(days - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned d = doy - (153 * mp + 2) / 5 + 1;
    const unsigned m = mp < 10 ? mp + 3 : mp - 9;
    const int64_t y = static_cast<int64_t>(yoe) + era * 400 + (m <= 2 ? 1 : 0);
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%04lld-%02u-%02uT%02u:%02u:%02u.%07uZ", static_cast<long long>(y), m, d,
                  static_cast<unsigned>(rem / 3600), static_cast<unsigned>(rem % 3600 / 60),
                  static_cast<unsigned>(rem % 60), frac);
    return buf;
}

inline std::string JsonEscape(const std::string& utf8)
{
    std::string out;
    out.reserve(utf8.size() + 2);
    for (const char ch : utf8) {
        const unsigned char c = static_cast<unsigned char>(ch);
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20 || c == 0x7F) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out.push_back(ch);
            }
        }
    }
    return out;
}

// Builds one JSON object on one line. Keys are written in call order.
class JsonLine {
public:
    JsonLine& str(const char* key, const std::string& utf8) { return raw(key, "\"" + JsonEscape(utf8) + "\""); }
    JsonLine& str(const char* key, const std::wstring& text) { return str(key, Narrow(text)); }
    JsonLine& num(const char* key, uint64_t v) { return raw(key, std::to_string(v)); }
    JsonLine& boolean(const char* key, bool v) { return raw(key, v ? "true" : "false"); }
    JsonLine& null(const char* key) { return raw(key, "null"); }
    JsonLine& time(const char* key, uint64_t ft) { return ft ? str(key, FileTimeToIso(ft)) : null(key); }
    JsonLine& raw(const char* key, const std::string& json)
    {
        body_ += (body_.empty() ? "" : ",");
        body_ += "\"";
        body_ += key;
        body_ += "\":";
        body_ += json;
        return *this;
    }
    std::string done() const { return "{" + body_ + "}"; }

private:
    std::string body_;
};

}  // namespace watcher
