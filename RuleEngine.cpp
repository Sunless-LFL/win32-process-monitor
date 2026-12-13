#include "RuleEngine.h"
#include <cstdio>
#include <cwctype>

RuleEngine::RuleEngine()
{
    // RULE 1 (PDF Security): a document reader should not start a shell or a
    // script host. This parent/child pattern is typical of malicious documents.
    pdfReaders = {
        L"AcroRd32.exe",     // Adobe Reader
        L"Acrobat.exe",      // Adobe Acrobat
        L"SumatraPDF.exe",
        L"FoxitPDFReader.exe",
        L"FoxitReader.exe",
        L"msedge.exe",       // sometimes used to open PDFs
        L"chrome.exe"        // sometimes used to open PDFs
    };

    suspiciousChildren = {
        L"cmd.exe",
        L"powershell.exe",
        L"pwsh.exe",
        L"wscript.exe",
        L"cscript.exe",
        L"mshta.exe",
        L"rundll32.exe",
        L"regsvr32.exe"
    };
}

bool RuleEngine::EqualsI(const std::wstring& a, const std::wstring& b)
{
    if (a.size() != b.size()) return false;

    for (size_t i = 0; i < a.size(); ++i)
    {
        if (towlower(a[i]) != towlower(b[i])) return false;
    }
    return true;
}

bool RuleEngine::InListI(const std::wstring& value, const std::vector<std::wstring>& list)
{
    for (const auto& x : list)
    {
        if (EqualsI(value, x)) return true;
    }
    return false;
}

bool RuleEngine::Evaluate(const ProcessEvent& event) const
{
    const bool parentIsPdfReader = InListI(event.parentName, pdfReaders);
    const bool childIsSuspicious = InListI(event.name, suspiciousChildren);

    if (parentIsPdfReader && childIsSuspicious)
    {
        wprintf(L"\n[ALERT][HIGH] PDF reader spawned suspicious child process\n"
                L"  Parent: %ls (PID %lu)\n"
                L"  Child : %ls (PID %lu)\n"
                L"  Path  : %ls\n\n",
                event.parentName.c_str(), event.parentPid,
                event.name.c_str(), event.pid,
                event.path.c_str());
        return true;
    }
    return false;
}
