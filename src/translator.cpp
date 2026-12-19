#include "translator.h"
#include "catalog_data.h"
#include <algorithm>
#include <cstring>
#include <cstdio>

namespace rexzh {

namespace {

inline bool IsWs(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

inline bool IsAsciiAlpha(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

inline bool IsAsciiDigit(unsigned char c) noexcept {
    return c >= '0' && c <= '9';
}

// Rex drops the tail of a run that has no break and is wider than the line
// (draw__fancy_layout_wrapped). A directory hash is one such run. Insert a hard
// break only once a line exceeds the dialog, preferring the previous '\' or '/'.
std::string BreakLongPath(std::string_view cap) {
    constexpr size_t kMax = 52;
    size_t run = 0;
    bool needs = false;
    for (unsigned char c : cap) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') run = 0;
        else if (++run > kMax) { needs = true; break; }
    }
    if (!needs) return std::string(cap);
    if (cap.find('\\') == std::string_view::npos && cap.find('/') == std::string_view::npos) {
        return std::string(cap);
    }
    std::string out;
    out.reserve(cap.size() + 8);
    size_t line = 0;
    size_t last_sep = std::string::npos;
    for (size_t i = 0; i < cap.size(); ++i) {
        const char c = cap[i];
        out.push_back(c);
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            line = 0;
            last_sep = std::string::npos;
            continue;
        }
        if (c == '\\' || c == '/') last_sep = out.size();
        if (++line < kMax || i + 1 == cap.size()) continue;
        if (last_sep != std::string::npos && last_sep < out.size()) {
            out.insert(last_sep, 1, '\n');
            line = out.size() - last_sep - 1;
            last_sep = std::string::npos;
        } else {
            out.push_back('\n');
            line = 0;
        }
    }
    return out;
}

inline bool IsNumericCapture(std::string_view sv) noexcept {
    if (sv.empty() || sv.size() > 24) return false;
    bool has_digit = false;
    for (unsigned char c : sv) {
        if (IsAsciiDigit(c)) {
            has_digit = true;
        } else if (c == '.' || c == ',' || c == '-' || c == '+' || c == ' ' ||
                   c == 'B' || c == 'K' || c == 'M' || c == 'G' || c == 'T' || c == 'i' || c == '%') {
            // allow formatted number or byte size
        } else {
            return false;
        }
    }
    return has_digit;
}

// Normalize curly quotes U+2018/2019/201C/201D and ellipsis U+2026 into ASCII equivalents.
size_t NormalizeUtf8(std::string_view in, char* buf, size_t cap) noexcept {
    size_t out = 0;
    const size_t n = in.size();
    for (size_t i = 0; i < n && out + 3 < cap; ) {
        unsigned char c = static_cast<unsigned char>(in[i]);
        if (c == 0xE2 && i + 2 < n && static_cast<unsigned char>(in[i + 1]) == 0x80) {
            unsigned char b2 = static_cast<unsigned char>(in[i + 2]);
            if (b2 == 0x98 || b2 == 0x99) { // ‘ ’
                buf[out++] = '\'';
                i += 3;
                continue;
            }
            if (b2 == 0x9C || b2 == 0x9D) { // “ ”
                buf[out++] = '"';
                i += 3;
                continue;
            }
            if (b2 == 0xA6) { // …
                buf[out++] = '.';
                buf[out++] = '.';
                buf[out++] = '.';
                i += 3;
                continue;
            }
        }
        buf[out++] = static_cast<char>(c);
        ++i;
    }
    return out;
}

int ParseMonth(std::string_view m) noexcept {
    static constexpr const char* kMonths[12] = {
        "January", "February", "March", "April", "May", "June",
        "July", "August", "September", "October", "November", "December"
    };
    static constexpr const char* kShort[12] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    for (int i = 0; i < 12; ++i) {
        if (m == kMonths[i] || m == kShort[i]) return i + 1;
    }
    return 0;
}

bool ParseSmallInt(std::string_view sv, int& val) noexcept {
    if (sv.empty() || sv.size() > 6) return false;
    int v = 0;
    for (unsigned char c : sv) {
        if (!IsAsciiDigit(c)) return false;
        v = v * 10 + (c - '0');
    }
    val = v;
    return true;
}

std::wstring UnescapeXml(std::wstring_view s) {
    std::wstring out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'&') {
            if (s.substr(i, 5) == L"&amp;") { out.push_back(L'&'); i += 4; continue; }
            if (s.substr(i, 4) == L"&lt;") { out.push_back(L'<'); i += 3; continue; }
            if (s.substr(i, 4) == L"&gt;") { out.push_back(L'>'); i += 3; continue; }
            if (s.substr(i, 6) == L"&quot;") { out.push_back(L'"'); i += 5; continue; }
            if (s.substr(i, 6) == L"&apos;") { out.push_back(L'\''); i += 5; continue; }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::wstring EscapeXml(std::wstring_view s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        switch (c) {
            case L'&': out += L"&amp;"; break;
            case L'<': out += L"&lt;"; break;
            case L'>': out += L"&gt;"; break;
            case L'"': out += L"&quot;"; break;
            case L'\'': out += L"&apos;"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

// Minimal JSON string-object reader for optional user override files: { "en": "zh", ... }
bool ParseJsonString(const std::string& s, size_t& i, std::string& out) {
    out.clear();
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    while (i < s.size()) {
        char c = s[i++];
        if (c == '"') return true;
        if (c == '\\') {
            if (i >= s.size()) return false;
            char e = s[i++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (i + 4 > s.size()) return false;
                    uint32_t cp = 0;
                    for (int k = 0; k < 4; ++k) {
                        char h = s[i++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= (h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= (h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= (h - 'A' + 10);
                        else return false;
                    }
                    if (cp < 0x80) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else {
                        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default: out.push_back(e); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

} // namespace

std::string WideToUtf8(std::wstring_view ws) {
    if (ws.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(std::string_view s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

bool ContainsCaseInsensitiveUtf8(std::string_view hay, std::string_view needle_lower) {
    if (needle_lower.empty()) return true;
    if (hay.size() < needle_lower.size()) return false;
    const size_t limit = hay.size() - needle_lower.size();
    for (size_t i = 0; i <= limit; ++i) {
        bool ok = true;
        for (size_t j = 0; j < needle_lower.size(); ++j) {
            unsigned char hc = static_cast<unsigned char>(hay[i + j]);
            unsigned char nc = static_cast<unsigned char>(needle_lower[j]);
            if (hc >= 'A' && hc <= 'Z') hc = static_cast<unsigned char>(hc - 'A' + 'a');
            if (nc >= 'A' && nc <= 'Z') nc = static_cast<unsigned char>(nc - 'A' + 'a');
            if (hc != nc) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}

Translator& Translator::Instance() {
    static Translator inst;
    return inst;
}

void Translator::Init(uintptr_t self_base, uintptr_t self_end, const wchar_t* self_dir) {
    self_base_ = self_base;
    self_end_ = self_end;

    exact_.reserve(std::size(data::kExact) * 2 + 64);
    for (const auto& p : data::kExact) {
        exact_.emplace(std::string_view(p.key, p.key_len), std::string_view(p.val, p.val_len));
    }
    categories_.reserve(std::size(data::kCategories) * 2);
    for (const auto& p : data::kCategories) {
        categories_.emplace(std::string_view(p.key, p.key_len), std::string_view(p.val, p.val_len));
    }
    tokens_.reserve(std::size(data::kValueTokens) * 2);
    for (const auto& p : data::kValueTokens) {
        tokens_.emplace(std::string_view(p.key, p.key_len), std::string_view(p.val, p.val_len));
    }
    for (uint16_t i = 0; i < static_cast<uint16_t>(std::size(data::kPatterns)); ++i) {
        uint8_t fc = data::kPatterns[i].first_char;
        pat_buckets_[fc < 128 ? fc : 0].push_back(i);
    }

    // Optional user override file (never created automatically!)
    wchar_t local_app[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, MAX_PATH) > 0) {
        std::wstring custom = std::wstring(local_app) + L"\\Superlogical\\Rex\\rex-zh.custom.json";
        LoadCustomJson(custom.c_str());
    }
    if (self_dir && self_dir[0]) {
        std::wstring local_custom = std::wstring(self_dir) + L"\\rex-zh.custom.json";
        LoadCustomJson(local_custom.c_str());
    }

    // Optional audit mode (REX_ZH_AUDIT=1 or file path)
    wchar_t audit_env[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"REX_ZH_AUDIT", audit_env, MAX_PATH);
    if (n > 0 && audit_env[0] != L'0') {
        std::wstring log_path;
        if (wcscmp(audit_env, L"1") == 0) {
            wchar_t tmp[MAX_PATH]{};
            GetTempPathW(MAX_PATH, tmp);
            log_path = std::wstring(tmp) + L"rex-zh-audit.log";
        } else {
            log_path = audit_env;
        }
        audit_file_ = CreateFileW(log_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (audit_file_ != INVALID_HANDLE_VALUE) {
            SetFilePointer(audit_file_, 0, nullptr, FILE_END);
            audit_enabled_ = true;
            char hdr[128];
            std::snprintf(hdr, sizeof(hdr), "\n=== Rex-ZH Audit Session PID=%lu ===\n", GetCurrentProcessId());
            DWORD wr = 0;
            WriteFile(audit_file_, hdr, static_cast<DWORD>(std::strlen(hdr)), &wr, nullptr);
        }
    }
}

void Translator::LoadCustomJson(const wchar_t* path) {
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 2 * 1024 * 1024) {
        CloseHandle(hf);
        return;
    }
    std::string content(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD rd = 0;
    BOOL ok = ReadFile(hf, content.data(), static_cast<DWORD>(content.size()), &rd, nullptr);
    CloseHandle(hf);
    if (!ok || rd == 0) return;
    content.resize(rd);

    size_t i = 0;
    auto skip_ws = [&]() {
        while (i < content.size() && (content[i] == ' ' || content[i] == '\t' || content[i] == '\r' || content[i] == '\n' || content[i] == ',')) ++i;
    };
    // Skip optional UTF-8 BOM
    if (content.size() >= 3 && (unsigned char)content[0] == 0xEF && (unsigned char)content[1] == 0xBB && (unsigned char)content[2] == 0xBF) i = 3;
    skip_ws();
    if (i >= content.size() || content[i] != '{') return;
    ++i;
    while (i < content.size()) {
        skip_ws();
        if (i >= content.size() || content[i] == '}') break;
        std::string k, v;
        if (!ParseJsonString(content, i, k)) break;
        skip_ws();
        if (i >= content.size() || content[i] != ':') break;
        ++i;
        skip_ws();
        if (!ParseJsonString(content, i, v)) {
            // Skip nested objects if user dropped full catalog format
            if (i < content.size() && content[i] == '{') {
                int depth = 1; ++i;
                while (i < content.size() && depth > 0) {
                    if (content[i] == '"') { std::string tmp; ParseJsonString(content, i, tmp); continue; }
                    if (content[i] == '{') ++depth;
                    else if (content[i] == '}') --depth;
                    ++i;
                }
            }
            continue;
        }
        if (!k.empty() && !v.empty()) {
            OdinString ik = Intern(k);
            OdinString iv = Intern(v);
            if (ik.ptr && iv.ptr) {
                exact_[std::string_view(ik.ptr, static_cast<size_t>(ik.len))] =
                    std::string_view(iv.ptr, static_cast<size_t>(iv.len));
                char nbuf[2048];
                if (k.size() < 600) {
                    size_t nl = NormalizeUtf8(k, nbuf, sizeof(nbuf));
                    if (std::string_view(nbuf, nl) != k) {
                        OdinString ink = Intern(std::string_view(nbuf, nl));
                        if (ink.ptr) {
                            exact_[std::string_view(ink.ptr, static_cast<size_t>(ink.len))] =
                                std::string_view(iv.ptr, static_cast<size_t>(iv.len));
                        }
                    }
                }
            }
        }
    }
}

bool Translator::IsOwnPointer(const char* p) const noexcept {
    const uintptr_t a = reinterpret_cast<uintptr_t>(p);
    if (a >= self_base_ && a < self_end_) return true;
    const size_t cnt = slab_count_.load(std::memory_order_acquire);
    for (size_t i = 0; i < cnt; ++i) {
        const uintptr_t sb = slab_bases_[i].load(std::memory_order_relaxed);
        if (a >= sb && a < sb + kSlabSize) return true;
    }
    return false;
}

bool Translator::LookupExactNoLock(std::string_view sv, std::string_view& val) const {
    auto it = exact_.find(sv);
    if (it != exact_.end()) {
        val = it->second;
        return true;
    }
    return false;
}

bool Translator::LookupTokenNoLock(std::string_view sv, std::string_view& val) const {
    auto it = tokens_.find(sv);
    if (it != tokens_.end()) {
        val = it->second;
        return true;
    }
    return false;
}

bool Translator::TranslateCategory(std::string_view input, OdinString& out) const {
    auto it = categories_.find(input);
    if (it == categories_.end()) return false;
    out.ptr = it->second.data();
    out.len = static_cast<int64_t>(it->second.size());
    return true;
}

bool Translator::TryDateOrDuration(std::string_view sv, std::string& out) const {
    // 1. "DD Month YYYY" (e.g., "14 December 2026")
    size_t sp1 = sv.find(' ');
    if (sp1 != std::string_view::npos && sp1 >= 1 && sp1 <= 12) {
        size_t sp2 = sv.find(' ', sp1 + 1);
        if (sp2 != std::string_view::npos && sv.find(' ', sp2 + 1) == std::string_view::npos) {
            std::string_view p1 = sv.substr(0, sp1);
            std::string_view p2 = sv.substr(sp1 + 1, sp2 - sp1 - 1);
            std::string_view p3 = sv.substr(sp2 + 1);
            int day = 0, year = 0, mon = 0;
            if (ParseSmallInt(p1, day) && day >= 1 && day <= 31 &&
                (mon = ParseMonth(p2)) > 0 &&
                ParseSmallInt(p3, year) && year >= 1970 && year <= 2199) {
                char buf[32];
                std::snprintf(buf, sizeof(buf), "%d\xe5\xb9\xb4%d\xe6\x9c\x88%d\xe6\x97\xa5", year, mon, day);
                out = buf;
                return true;
            }
            // 2. "Month DD, YYYY"
            if ((mon = ParseMonth(p1)) > 0 && !p2.empty() && p2.back() == ',' &&
                ParseSmallInt(p2.substr(0, p2.size() - 1), day) && day >= 1 && day <= 31 &&
                ParseSmallInt(p3, year) && year >= 1970 && year <= 2199) {
                char buf[32];
                std::snprintf(buf, sizeof(buf), "%d\xe5\xb9\xb4%d\xe6\x9c\x88%d\xe6\x97\xa5", year, mon, day);
                out = buf;
                return true;
            }
        }
    }
    return false;
}

bool Translator::MatchPattern(size_t pat_idx, std::string_view sv, std::string_view caps[8]) const {
    const auto& pd = data::kPatterns[pat_idx];
    const auto* segs = &data::kTmplSegs[pd.tmpl_off];
    const uint8_t cnt = pd.tmpl_cnt;

    size_t pos = 0;
    for (uint8_t si = 0; si < cnt; ++si) {
        const auto& seg = segs[si];
        if (!seg.is_slot) {
            if (pos + seg.lit_len > sv.size()) return false;
            if (std::memcmp(sv.data() + pos, seg.lit, seg.lit_len) != 0) return false;
            pos += seg.lit_len;
        } else {
            if (seg.slot_idx >= 8) return false;
            if (si + 1 == cnt) {
                // Trailing slot: capture rest of string
                std::string_view cap = sv.substr(pos);
                if (cap.empty()) return false;
                if (seg.is_num && !IsNumericCapture(cap)) return false;
                caps[seg.slot_idx] = cap;
                pos = sv.size();
            } else {
                const auto& next_lit = segs[si + 1];
                if (next_lit.is_slot) return false;
                // Find next occurrence of next_lit starting at pos + 1
                if (pos + 1 > sv.size()) return false;
                size_t found = sv.find(std::string_view(next_lit.lit, next_lit.lit_len), pos + 1);
                if (found == std::string_view::npos) return false;
                std::string_view cap = sv.substr(pos, found - pos);
                if (cap.empty()) return false;
                if (seg.is_num && !IsNumericCapture(cap)) return false;
                caps[seg.slot_idx] = cap;
                pos = found;
            }
        }
    }
    return pos == sv.size();
}

std::string Translator::TransformCapture(std::string_view cap) const {
    if (cap.empty()) return {};
    std::string_view tok;
    if (LookupTokenNoLock(cap, tok)) {
        return std::string(tok);
    }
    std::string tmp;
    if (TryDateOrDuration(cap, tmp)) {
        return tmp;
    }
    // Check "(Admin)" suffix inside captures like "Open New Tab: Command Prompt (Admin)"
    if (cap.size() > 8 && cap.substr(cap.size() - 8) == " (Admin)") {
        std::string_view base = cap.substr(0, cap.size() - 8);
        std::string_view bval;
        if (LookupExactNoLock(base, bval) || LookupTokenNoLock(base, bval)) {
            return std::string(bval) + "\xef\xbc\x88\xe7\xae\xa1\xe7\x90\x86\xe5\x91\x98\xef\xbc\x89"; // （管理员）
        }
        return std::string(base) + "\xef\xbc\x88\xe7\xae\xa1\xe7\x90\x86\xe5\x91\x98\xef\xbc\x89";
    }
    // Check "N seconds" / "N minutes" / "N hours" / "N days" etc. inside "{0} ago" or "Last Checked: {0}"
    size_t sp = cap.find(' ');
    if (sp != std::string_view::npos && sp + 1 < cap.size()) {
        std::string_view left = cap.substr(0, sp);
        std::string_view right = cap.substr(sp + 1);
        int num = 0;
        if (ParseSmallInt(left, num) && LookupTokenNoLock(right, tok)) {
            return std::string(left) + " " + std::string(tok);
        }
        // e.g. "5 minutes ago"
        if (cap.size() > 4 && cap.substr(cap.size() - 4) == " ago") {
            std::string_view inner = cap.substr(0, cap.size() - 4);
            std::string inner_tr = TransformCapture(inner);
            if (inner_tr != inner) {
                return inner_tr + "\xe5\x89\x8d"; // 前
            }
        }
    }
    return BreakLongPath(cap);
}

bool Translator::TryPattern(std::string_view sv, std::string& out) const {
    auto try_bucket = [&](const std::vector<uint16_t>& bucket) -> bool {
        for (uint16_t idx : bucket) {
            std::string_view caps[8]{};
            if (MatchPattern(idx, sv, caps)) {
                const auto& pd = data::kPatterns[idx];
                const auto* rsegs = &data::kReplSegs[pd.repl_off];
                out.clear();
                out.reserve(sv.size() + 32);
                for (uint8_t ri = 0; ri < pd.repl_cnt; ++ri) {
                    const auto& rs = rsegs[ri];
                    if (!rs.is_slot) {
                        out.append(rs.lit, rs.lit_len);
                    } else if (rs.slot_idx < 8) {
                        out += TransformCapture(caps[rs.slot_idx]);
                    }
                }
                return true;
            }
        }
        return false;
    };

    if (!sv.empty()) {
        unsigned char c0 = static_cast<unsigned char>(sv[0]);
        if (c0 > 0 && c0 < 128 && !pat_buckets_[c0].empty()) {
            if (try_bucket(pat_buckets_[c0])) return true;
        }
    }
    return try_bucket(pat_buckets_[0]);
}

OdinString Translator::Intern(std::string_view utf8) {
    // Caller must hold lock_ exclusive (or call during single-threaded Init).
    if (utf8.empty()) return {nullptr, 0};
    const size_t need = utf8.size() + 1;
    if (need > kSlabSize) return {nullptr, 0};

    if (slabs_.empty() || slab_used_ + need > kSlabSize) {
        if (slabs_.size() >= kMaxSlabs) return {nullptr, 0};
        auto* slab = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 0, kSlabSize));
        if (!slab) return {nullptr, 0};
        const size_t idx = slabs_.size();
        slabs_.push_back(slab);
        slab_bases_[idx].store(reinterpret_cast<uintptr_t>(slab), std::memory_order_relaxed);
        slab_count_.store(idx + 1, std::memory_order_release);
        slab_used_ = 0;
    }
    char* dst = reinterpret_cast<char*>(slabs_.back() + slab_used_);
    std::memcpy(dst, utf8.data(), utf8.size());
    dst[utf8.size()] = '\0';
    slab_used_ += need;
    return {dst, static_cast<int64_t>(utf8.size())};
}

void Translator::AuditLogLine(const char* line) {
    if (!audit_enabled_ || audit_file_ == INVALID_HANDLE_VALUE || !line) return;
    AcquireSRWLockExclusive(&lock_);
    DWORD wr = 0;
    WriteFile(audit_file_, line, static_cast<DWORD>(std::strlen(line)), &wr, nullptr);
    WriteFile(audit_file_, "\n", 1, &wr, nullptr);
    ReleaseSRWLockExclusive(&lock_);
}

void Translator::RecordAudit(const char* tag, std::string_view sv) {
    if (!audit_enabled_ || audit_file_ == INVALID_HANDLE_VALUE) return;
    // Skip obvious non-UI tokens or already-CJK strings in audit log to keep it readable
    if (sv.size() <= 1 || sv.size() > 600) return;
    // Caller holds lock_ exclusive
    std::string key(sv);
    if (!audit_seen_.insert(key).second) return;
    std::string line;
    line.reserve(sv.size() + 24);
    line += '[';
    line += (tag ? tag : "UI");
    line += "] ";
    for (char c : sv) {
        if (c == '\n') line += "\\n";
        else if (c == '\r') line += "\\r";
        else if (c == '\t') line += "\\t";
        else line.push_back(c);
    }
    line.push_back('\n');
    DWORD wr = 0;
    WriteFile(audit_file_, line.data(), static_cast<DWORD>(line.size()), &wr, nullptr);
}

bool Translator::Translate(std::string_view input, const char* tag, OdinString& out) {
    if (input.empty() || input.size() > 2048 || !input.data()) return false;
    if (IsOwnPointer(input.data())) return false;

    bool has_alpha = false;
    bool has_e2 = false;
    for (unsigned char c : input) {
        if (IsAsciiAlpha(c)) has_alpha = true;
        else if (c == 0xE2) has_e2 = true;
    }
    if (!has_alpha) return false;

    // 1. Check raw exact match first (lock-free, zero alloc!)
    std::string_view val;
    if (LookupExactNoLock(input, val)) {
        out.ptr = val.data();
        out.len = static_cast<int64_t>(val.size());
        return true;
    }

    // 2. Check normalized raw exact match
    char nbuf[2560];
    std::string_view norm_in = input;
    if (has_e2 && input.size() < 2000) {
        size_t nl = NormalizeUtf8(input, nbuf, sizeof(nbuf));
        norm_in = std::string_view(nbuf, nl);
        if (norm_in != input && LookupExactNoLock(norm_in, val)) {
            out.ptr = val.data();
            out.len = static_cast<int64_t>(val.size());
            return true;
        }
    }

    // 3. Split leading/trailing whitespace
    size_t lead = 0;
    while (lead < input.size() && IsWs(static_cast<unsigned char>(input[lead]))) ++lead;
    size_t trail = input.size();
    while (trail > lead && IsWs(static_cast<unsigned char>(input[trail - 1]))) --trail;
    if (lead == trail) return false;
    const std::string_view lead_ws = input.substr(0, lead);
    const std::string_view core = input.substr(lead, trail - lead);
    const std::string_view trail_ws = input.substr(trail);

    // 4. Check shared caches (dynamic hit / negative miss)
    AcquireSRWLockShared(&lock_);
    if (miss_cache_.find(input) != miss_cache_.end()) {
        ReleaseSRWLockShared(&lock_);
        return false;
    }
    auto dit = dyn_cache_.find(input);
    if (dit != dyn_cache_.end()) {
        out = dit->second;
        ReleaseSRWLockShared(&lock_);
        return true;
    }
    ReleaseSRWLockShared(&lock_);

    // 5. Try trimmed exact, date/duration, and dynamic pattern match
    std::string_view norm_core = core;
    char cbuf[2560];
    if (has_e2 && core.size() < 2000) {
        size_t nl = NormalizeUtf8(core, cbuf, sizeof(cbuf));
        norm_core = std::string_view(cbuf, nl);
    }

    std::string translated_core;
    bool matched = false;
    if (lead > 0 || trail < input.size()) {
        if (LookupExactNoLock(core, val) || (norm_core != core && LookupExactNoLock(norm_core, val))) {
            translated_core.assign(val.data(), val.size());
            matched = true;
        }
    }
    if (!matched && TryDateOrDuration(norm_core, translated_core)) {
        matched = true;
    }
    if (!matched && TryPattern(norm_core, translated_core)) {
        matched = true;
    }
    // Handle tooltip/menu measurement strings with trailing shortcut or (Admin), e.g.:
    //   "Close Pane (Ctrl+Shift+W)" -> "关闭窗格 (Ctrl+Shift+W)"
    //   "Show Activity (Ctrl+.)"    -> "显示活动 (Ctrl+.)"
    if (!matched && norm_core.size() >= 6 && norm_core.back() == ')') {
        size_t lp = norm_core.rfind(" (");
        if (lp != std::string_view::npos && lp > 0 && lp + 3 < norm_core.size()) {
            std::string_view left = norm_core.substr(0, lp);
            std::string_view inner = norm_core.substr(lp + 2, norm_core.size() - lp - 3);
            bool is_shortcut = (inner.find('+') != std::string_view::npos) ||
                               inner == "Esc" || inner == "Enter" || inner == "Tab" || inner == "Space" ||
                               (inner.size() >= 2 && inner.size() <= 3 && inner[0] == 'F' && IsAsciiDigit(static_cast<unsigned char>(inner[1])));
            std::string_view lval;
            if (is_shortcut && LookupExactNoLock(left, lval)) {
                translated_core.assign(lval.data(), lval.size());
                translated_core.append(" (");
                translated_core.append(inner.data(), inner.size());
                translated_core.push_back(')');
                matched = true;
            }
        }
    }

    // 6. Store in cache / audit log
    AcquireSRWLockExclusive(&lock_);
    if (matched) {
        auto dit2 = dyn_cache_.find(input);
        if (dit2 != dyn_cache_.end()) {
            out = dit2->second;
            ReleaseSRWLockExclusive(&lock_);
            return true;
        }
        std::string full;
        full.reserve(lead_ws.size() + translated_core.size() + trail_ws.size());
        full.append(lead_ws);
        full.append(translated_core);
        full.append(trail_ws);
        OdinString interned = Intern(full);
        if (interned.ptr) {
            if (dyn_cache_.size() < 32768) {
                dyn_cache_.emplace(std::string(input), interned);
            }
            out = interned;
            ReleaseSRWLockExclusive(&lock_);
            return true;
        }
        ReleaseSRWLockExclusive(&lock_);
        return false;
    } else {
        if (miss_cache_.size() < 4096) {
            miss_cache_.emplace(input);
        }
        if (audit_enabled_) {
            RecordAudit(tag, core);
        }
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }
}

bool Translator::TranslateWide(std::wstring_view input, bool strip_accel, const char* tag, std::wstring& out) {
    if (input.empty() || input.size() > 2048) return false;
    std::wstring cleaned;
    std::wstring_view target = input;
    if (strip_accel && input.find(L'&') != std::wstring_view::npos) {
        cleaned.reserve(input.size());
        for (size_t i = 0; i < input.size(); ++i) {
            if (input[i] == L'&') {
                if (i + 1 < input.size() && input[i + 1] == L'&') {
                    cleaned.push_back(L'&');
                    ++i;
                }
                continue;
            }
            cleaned.push_back(input[i]);
        }
        target = cleaned;
    }
    std::string utf8 = WideToUtf8(target);
    OdinString tr{};
    if (!Translate(utf8, tag, tr)) return false;
    out = Utf8ToWide(std::string_view(tr.ptr, static_cast<size_t>(tr.len)));
    return !out.empty();
}

bool Translator::TranslateMenuWide(std::wstring_view input, const char* tag, std::wstring& out) {
    if (input.empty()) return false;
    size_t tab = input.find(L'\t');
    if (tab != std::wstring_view::npos) {
        std::wstring_view left = input.substr(0, tab);
        std::wstring_view right = input.substr(tab);
        std::wstring tr_left;
        if (TranslateWide(left, true, tag, tr_left)) {
            out = tr_left + std::wstring(right);
            return true;
        }
        return false;
    }
    return TranslateWide(input, true, tag, out);
}

bool Translator::TranslateToastXml(std::wstring_view xml, std::wstring& out) {
    if (xml.size() < 20 || xml.rfind(L"<toast ", 0) != 0) return false;
    out.clear();
    out.reserve(xml.size() + 32);
    bool changed = false;
    size_t pos = 0;
    while (pos < xml.size()) {
        size_t open = xml.find(L"<text", pos);
        if (open == std::wstring_view::npos) {
            out.append(xml.substr(pos));
            break;
        }
        size_t gt = xml.find(L'>', open);
        if (gt == std::wstring_view::npos) {
            out.append(xml.substr(pos));
            break;
        }
        size_t close = xml.find(L"</text>", gt + 1);
        if (close == std::wstring_view::npos) {
            out.append(xml.substr(pos));
            break;
        }
        out.append(xml.substr(pos, gt + 1 - pos));
        std::wstring_view raw_body = xml.substr(gt + 1, close - (gt + 1));
        std::wstring unesc = UnescapeXml(raw_body);
        std::wstring tr;
        if (TranslateWide(unesc, false, "TOAST_XML", tr)) {
            out.append(EscapeXml(tr));
            changed = true;
        } else {
            out.append(raw_body);
        }
        out.append(L"</text>");
        pos = close + 7;
    }
    return changed;
}

} // namespace rexzh
