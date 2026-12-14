// Executable hash and signature metadata, computed on demand and cached per
// file version (path, size, last write time). Windows only.
#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>

namespace watcher {

struct ImageInfo {
    std::string sha256;         // lowercase hex; empty if not computed
    std::string hashStatus;     // computed, too_large, unreadable, not_requested
    std::string signature;      // valid, unsigned, untrusted, invalid, error, not_requested
    std::string signatureKind;  // embedded, catalog or empty
    std::wstring signer;        // subject of the leaf signing certificate, if valid or untrusted
};

class ImageIdentity {
public:
    ImageIdentity(bool hash, bool signature, uint64_t maxHashBytes);
    ~ImageIdentity();
    ImageInfo Lookup(const std::wstring& path);

    bool hashing() const { return hash_; }
    bool signing() const { return signature_; }
    uint64_t computed() const { return computed_; }
    uint64_t cacheHits() const { return hits_; }

private:
    bool hash_, signature_;
    uint64_t maxHashBytes_;
    uint64_t computed_ = 0, hits_ = 0;
    std::unordered_map<std::wstring, ImageInfo> cache_;
    void* catAdmin_ = nullptr;  // HCATADMIN for SHA-256 catalogs

    std::string Sha256(const std::wstring& path, std::string& status) const;
    void Verify(const std::wstring& path, ImageInfo& info);
};

}  // namespace watcher
