#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <cstddef>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace rexzh {

struct OdinString {
    const char* ptr;
    int64_t len;
};

struct SvHash {
    using is_transparent = void;
    size_t operator()(std::string_view sv) const noexcept {
        // 64-bit FNV-1a
        uint64_t h = 14695981039346656037ULL;
        for (unsigned char c : sv) {
            h ^= c;
            h *= 1099511628211ULL;
        }
        return static_cast<size_t>(h);
    }
    size_t operator()(const std::string& s) const noexcept {
        return (*this)(std::string_view(s));
    }
};

struct SvEq {
    using is_transparent = void;
    bool operator()(std::string_view a, std::string_view b) const noexcept {
        return a == b;
    }
};

class Translator {
public:
    static Translator& Instance();

    void Init(uintptr_t self_base, uintptr_t self_end, const wchar_t* self_dir);

    // Zero-allocation fast path on exact hits and already-translated strings.
    // Returns true if translated, setting `out` to a permanent ('static or slab) UTF-8 string.
    bool Translate(std::string_view input, const char* tag, OdinString& out);

    // Category-only translation (Action_Info.category).
    bool TranslateCategory(std::string_view input, OdinString& out) const;

    // Native Win32 UTF-16 helpers.
    bool TranslateWide(std::wstring_view input, bool strip_accel, const char* tag, std::wstring& out);
    bool TranslateMenuWide(std::wstring_view input, const char* tag, std::wstring& out);
    bool TranslateToastXml(std::wstring_view xml, std::wstring& out);

    void AuditLogLine(const char* line);
    bool IsAuditEnabled() const noexcept { return audit_enabled_; }

private:
    Translator() = default;

    bool LookupExactNoLock(std::string_view sv, std::string_view& val) const;
    bool LookupTokenNoLock(std::string_view sv, std::string_view& val) const;
    bool TryDateOrDuration(std::string_view sv, std::string& out) const;
    bool TryPattern(std::string_view sv, std::string& out) const;
    bool MatchPattern(size_t pat_idx, std::string_view sv, std::string_view caps[8]) const;
    std::string TransformCapture(std::string_view cap) const;

    OdinString Intern(std::string_view utf8);
    void RecordAudit(const char* tag, std::string_view sv);
    void LoadCustomJson(const wchar_t* path);
    bool IsOwnPointer(const char* p) const noexcept;

    uintptr_t self_base_ = 0;
    uintptr_t self_end_ = 0;

    // Immutable after Init() -> lock-free reads!
    std::unordered_map<std::string_view, std::string_view, SvHash, SvEq> exact_;
    std::unordered_map<std::string_view, std::string_view, SvHash, SvEq> categories_;
    std::unordered_map<std::string_view, std::string_view, SvHash, SvEq> tokens_;
    std::vector<uint16_t> pat_buckets_[128];

    // Protected by lock_
    SRWLOCK lock_ = SRWLOCK_INIT;
    std::vector<uint8_t*> slabs_;
    size_t slab_used_ = 0;
    static constexpr size_t kSlabSize = 64 * 1024;
    static constexpr size_t kMaxSlabs = 64; // <= 4 MB hard cap
    std::atomic<size_t> slab_count_{0};
    std::atomic<uintptr_t> slab_bases_[kMaxSlabs]{};

    std::unordered_map<std::string, OdinString, SvHash, SvEq> dyn_cache_;
    std::unordered_set<std::string, SvHash, SvEq> miss_cache_;
    std::unordered_set<std::string, SvHash, SvEq> audit_seen_;
    bool audit_enabled_ = false;
    HANDLE audit_file_ = INVALID_HANDLE_VALUE;
};

std::string WideToUtf8(std::wstring_view ws);
std::wstring Utf8ToWide(std::string_view s);
bool ContainsCaseInsensitiveUtf8(std::string_view haystack, std::string_view needle_lower);

} // namespace rexzh
