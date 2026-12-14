#include "ImageIdentity.h"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <softpub.h>
#include <wintrust.h>
#include <mscat.h>

#include <cwctype>
#include <vector>

namespace watcher {
namespace {

std::string Hex(const BYTE* data, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 15]);
    }
    return out;
}

std::string Classify(LONG status)
{
    switch (static_cast<HRESULT>(status)) {
    case ERROR_SUCCESS: return "valid";
    case TRUST_E_NOSIGNATURE:
    case TRUST_E_SUBJECT_FORM_UNKNOWN:
    case TRUST_E_PROVIDER_UNKNOWN: return "unsigned";
    case CERT_E_UNTRUSTEDROOT:
    case CERT_E_CHAINING:
    case CERT_E_EXPIRED:
    case CERT_E_UNTRUSTEDTESTROOT:
    case TRUST_E_EXPLICIT_DISTRUST: return "untrusted";
    case TRUST_E_BAD_DIGEST:
    case TRUST_E_SUBJECT_NOT_TRUSTED:
    case CRYPT_E_SECURITY_SETTINGS: return "invalid";
    default: return "error";
    }
}

// Runs WinVerifyTrust with no UI, no revocation checks and cache-only URL
// retrieval, so verification never reaches the network.
LONG Trust(WINTRUST_DATA& data, std::wstring& signer)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    const LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);
    if (data.hWVTStateData) {
        if (CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(data.hWVTStateData)) {
            CRYPT_PROVIDER_SGNR* sg = WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0);
            if (sg && sg->csCertChain > 0 && sg->pasCertChain && sg->pasCertChain[0].pCert) {
                wchar_t name[256];
                if (CertGetNameStringW(sg->pasCertChain[0].pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 256) > 1)
                    signer = name;
            }
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);
    return status;
}

}  // namespace

ImageIdentity::ImageIdentity(bool hash, bool signature, uint64_t maxHashBytes)
    : hash_(hash), signature_(signature), maxHashBytes_(maxHashBytes)
{
    if (signature_) {
        HCATADMIN admin = nullptr;
        if (CryptCATAdminAcquireContext2(&admin, nullptr, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) catAdmin_ = admin;
    }
}

ImageIdentity::~ImageIdentity()
{
    if (catAdmin_) CryptCATAdminReleaseContext(static_cast<HCATADMIN>(catAdmin_), 0);
}

ImageInfo ImageIdentity::Lookup(const std::wstring& path)
{
    ImageInfo info;
    info.hashStatus = hash_ ? "unreadable" : "not_requested";
    info.signature = signature_ ? "error" : "not_requested";
    if ((!hash_ && !signature_) || path.empty()) return info;

    WIN32_FILE_ATTRIBUTE_DATA attrs;
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attrs)) return info;
    std::wstring key;
    for (wchar_t c : path) key.push_back(static_cast<wchar_t>(std::towlower(c)));
    key += L"|" + std::to_wstring((static_cast<uint64_t>(attrs.nFileSizeHigh) << 32) | attrs.nFileSizeLow) + L"|" +
           std::to_wstring((static_cast<uint64_t>(attrs.ftLastWriteTime.dwHighDateTime) << 32) |
                           attrs.ftLastWriteTime.dwLowDateTime);
    const auto hit = cache_.find(key);
    if (hit != cache_.end()) {
        ++hits_;
        return hit->second;
    }
    if (hash_) info.sha256 = Sha256(path, info.hashStatus);
    if (signature_) Verify(path, info);
    ++computed_;
    if (cache_.size() >= 4096) cache_.clear();  // bound memory; rebuilt on demand
    cache_.emplace(key, info);
    return info;
}

std::string ImageIdentity::Sha256(const std::wstring& path, std::string& status) const
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        status = "unreadable";
        return "";
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || static_cast<uint64_t>(size.QuadPart) > maxHashBytes_) {
        CloseHandle(file);
        status = "too_large";
        return "";
    }
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    std::string out;
    status = "unreadable";
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) == 0) {
        std::vector<BYTE> buf(1 << 16);
        DWORD got = 0;
        bool ok = true;
        while (ok && ReadFile(file, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) && got > 0)
            ok = BCryptHashData(h, buf.data(), got, 0) == 0;
        BYTE digest[32];
        if (ok && BCryptFinishHash(h, digest, sizeof(digest), 0) == 0) {
            out = Hex(digest, sizeof(digest));
            status = "computed";
        }
    }
    if (h) BCryptDestroyHash(h);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(file);
    return out;
}

void ImageIdentity::Verify(const std::wstring& path, ImageInfo& info)
{
    WINTRUST_FILE_INFO file{};
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = path.c_str();
    WINTRUST_DATA data{};
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file;
    std::wstring signer;
    LONG status = Trust(data, signer);
    if (status != static_cast<LONG>(TRUST_E_NOSIGNATURE) && status != static_cast<LONG>(TRUST_E_SUBJECT_FORM_UNKNOWN)) {
        info.signature = Classify(status);
        info.signatureKind = "embedded";
        if (info.signature == "valid" || info.signature == "untrusted") info.signer = signer;
        return;
    }
    // No embedded signature: most Windows binaries are signed through a catalog.
    info.signature = "unsigned";
    if (!catAdmin_) return;
    HANDLE fh = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                            OPEN_EXISTING, 0, nullptr);
    if (fh == INVALID_HANDLE_VALUE) {
        info.signature = "error";
        return;
    }
    DWORD hashSize = 0;
    CryptCATAdminCalcHashFromFileHandle2(static_cast<HCATADMIN>(catAdmin_), fh, &hashSize, nullptr, 0);
    std::vector<BYTE> hash(hashSize ? hashSize : 1);
    if (!hashSize ||
        !CryptCATAdminCalcHashFromFileHandle2(static_cast<HCATADMIN>(catAdmin_), fh, &hashSize, hash.data(), 0)) {
        CloseHandle(fh);
        return;
    }
    HCATINFO cat = CryptCATAdminEnumCatalogFromHash(static_cast<HCATADMIN>(catAdmin_), hash.data(), hashSize, 0, nullptr);
    if (!cat) {
        CloseHandle(fh);
        return;
    }
    CATALOG_INFO ci{};
    ci.cbStruct = sizeof(ci);
    if (CryptCATCatalogInfoFromContext(cat, &ci, 0)) {
        std::string tagNarrow = Hex(hash.data(), hashSize);
        std::wstring tag(tagNarrow.begin(), tagNarrow.end());
        for (auto& c : tag) c = static_cast<wchar_t>(std::towupper(c));
        WINTRUST_CATALOG_INFO wci{};
        wci.cbStruct = sizeof(wci);
        wci.pcwszCatalogFilePath = ci.wszCatalogFile;
        wci.pcwszMemberTag = tag.c_str();
        wci.pcwszMemberFilePath = path.c_str();
        wci.hMemberFile = fh;
        wci.pbCalculatedFileHash = hash.data();
        wci.cbCalculatedFileHash = hashSize;
        wci.hCatAdmin = static_cast<HCATADMIN>(catAdmin_);
        WINTRUST_DATA cdata{};
        cdata.dwUnionChoice = WTD_CHOICE_CATALOG;
        cdata.pCatalog = &wci;
        signer.clear();
        status = Trust(cdata, signer);
        info.signature = Classify(status);
        info.signatureKind = "catalog";
        if (info.signature == "valid" || info.signature == "untrusted") info.signer = signer;
    }
    CryptCATAdminReleaseCatalogContext(static_cast<HCATADMIN>(catAdmin_), cat, 0);
    CloseHandle(fh);
}

}  // namespace watcher
