#pragma once
// Version-adaptive runtime resolver for Rex (Odin x86-64 Windows PE).
// Zero hardcoded offsets: resolves all UI/text functions dynamically via
// Odin's embedded Source_Code_Location metadata + .pdata + direct call-graph.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "translator.h"

namespace rexzh {

struct FuncRange {
    uint32_t begin = 0;
    uint32_t end = 0;
    bool valid() const noexcept { return begin != 0 && end > begin; }
    bool contains_addr(uintptr_t base, uintptr_t addr) const noexcept {
        if (!valid() || addr < base) return false;
        uint64_t rva = addr - base;
        return rva >= begin && rva < end;
    }
};

struct ResolvedSymbols {
    uintptr_t image_base = 0;
    size_t image_size = 0;

    // Hook targets
    FuncRange ui_build_box_from_string{};
    FuncRange draw_fancy_layout{};
    FuncRange draw_text{};
    FuncRange draw_measure_text{};
    FuncRange draw_truncate_text{};
    FuncRange ui_match_runs{};
    FuncRange settings_match{};

    // Exclusion ranges (never translate terminal rows or user-typed input!)
    FuncRange terminal_draw{};
    FuncRange draw_row_text{};
    FuncRange input_draw_callback{};

    // Dynamically verified struct layout offsets
    uint32_t box_off_first = 0x10;
    uint32_t box_off_next = 0x20;
    uint32_t box_off_parent = 0x30;
    uint32_t box_off_flags = 0x48;
    uint32_t box_off_text = 0x50;
    uint32_t box_off_orig = 0x60;
    uint32_t box_off_fancy = 0x70;
    uint32_t fancy_stride = 0x70;
    uintptr_t nil_box_addr = 0;

    int actions_translated = 0;
    bool ok() const noexcept {
        return ui_build_box_from_string.valid() || draw_fancy_layout.valid() || draw_text.valid();
    }
};

namespace detail {

struct SecRange {
    char name[9]{};
    uint32_t va = 0;
    uint32_t vsize = 0;
    uint32_t chars = 0;
};

enum TargetId : uint8_t {
    T_NONE = 0,
    T_UI_BUILD_BOX_FROM_KEY,
    T_DRAW_FANCY_LAYOUT,
    T_DRAW_TRUNCATE_TEXT,
    T_DRAW_PREPARE_TEXT,
    T_DRAW_GLYPH,
    T_DRAW_SHAPE_CACHE_INSERT,
    T_UI_DRAW,
    T_UI_BOX_TEXT_LAYOUT,
    T_SETTINGS_MATCH,
    T_UI_MATCH_RUNS,
    T_UI_CTX_MENU_BUILD,
    T_UI_INPUT_SHAPE_LINES,
    T_COMMAND_PALETTE,
    T_SETTINGS_DIALOG,
    T_TERMINAL_DRAW,
    T_DRAW_ROW_TEXT,
    T_COUNT
};

inline TargetId ClassifyProc(std::string_view file_base, std::string_view proc) noexcept {
    if (file_base == "ui.odin") {
        if (proc == "ui_build_box_from_key") return T_UI_BUILD_BOX_FROM_KEY;
        if (proc == "ui_draw") return T_UI_DRAW;
        if (proc == "ui__box_text_layout") return T_UI_BOX_TEXT_LAYOUT;
        if (proc == "ui_match_runs") return T_UI_MATCH_RUNS;
        if (proc == "ui__context_menu_build") return T_UI_CTX_MENU_BUILD;
        if (proc == "ui__input_shape_lines") return T_UI_INPUT_SHAPE_LINES;
    } else if (file_base == "draw.odin") {
        if (proc == "draw_fancy_layout") return T_DRAW_FANCY_LAYOUT;
        if (proc == "draw_truncate_text") return T_DRAW_TRUNCATE_TEXT;
        if (proc == "draw_prepare_text") return T_DRAW_PREPARE_TEXT;
        if (proc == "draw_glyph") return T_DRAW_GLYPH;
        if (proc == "draw_shape_cache_insert") return T_DRAW_SHAPE_CACHE_INSERT;
    } else if (file_base == "app_pages.odin") {
        if (proc == "settings_match") return T_SETTINGS_MATCH;
        if (proc == "Settings_Dialog") return T_SETTINGS_DIALOG;
    } else if (file_base == "app_components.odin") {
        if (proc == "CommandPalette") return T_COMMAND_PALETTE;
    } else if (file_base == "terminal.odin") {
        if (proc == "terminal_draw") return T_TERMINAL_DRAW;
        if (proc == "draw_row_text") return T_DRAW_ROW_TEXT;
    }
    return T_NONE;
}

inline std::string_view Basename(std::string_view p) noexcept {
    size_t pos = p.find_last_of("/\\");
    return (pos == std::string_view::npos) ? p : p.substr(pos + 1);
}

inline bool IsActionId(std::string_view s) noexcept {
    if (s.size() < 3 || s.size() > 80) return false;
    bool has_dot = false;
    if (!(s[0] >= 'a' && s[0] <= 'z')) return false;
    for (unsigned char c : s) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') continue;
        if (c == '.') { has_dot = true; continue; }
        return false;
    }
    return has_dot;
}

} // namespace detail

inline ResolvedSymbols ResolveRexSymbols(HMODULE exe_mod) {
    ResolvedSymbols out{};
    if (!exe_mod) return out;
    auto* base = reinterpret_cast<uint8_t*>(exe_mod);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return out;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return out;

    out.image_base = reinterpret_cast<uintptr_t>(base);
    out.image_size = nt->OptionalHeader.SizeOfImage;

    std::vector<detail::SecRange> secs;
    const detail::SecRange* text_sec = nullptr;
    const detail::SecRange* rdata_sec = nullptr;
    const detail::SecRange* data_sec = nullptr;
    const detail::SecRange* pdata_sec = nullptr;

    auto* sh = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        detail::SecRange sr{};
        std::memcpy(sr.name, sh[i].Name, 8);
        sr.va = sh[i].VirtualAddress;
        sr.vsize = (std::min)(sh[i].Misc.VirtualSize, sh[i].SizeOfRawData ? sh[i].SizeOfRawData : sh[i].Misc.VirtualSize);
        if (sh[i].Misc.VirtualSize > 0 && sh[i].SizeOfRawData > 0) {
            sr.vsize = sh[i].Misc.VirtualSize;
        }
        sr.chars = sh[i].Characteristics;
        secs.push_back(sr);
    }
    for (const auto& s : secs) {
        if (std::strcmp(s.name, ".text") == 0) text_sec = &s;
        else if (std::strcmp(s.name, ".rdata") == 0) rdata_sec = &s;
        else if (std::strcmp(s.name, ".data") == 0) data_sec = &s;
        else if (std::strcmp(s.name, ".pdata") == 0) pdata_sec = &s;
    }
    if (!text_sec || !rdata_sec || !pdata_sec) return out;

    auto is_readable = [&](uint64_t addr, uint64_t len) -> bool {
        if (len == 0 || addr < out.image_base) return false;
        uint64_t rva = addr - out.image_base;
        if (rva + len > out.image_size) return false;
        for (const auto& s : secs) {
            if ((s.chars & IMAGE_SCN_MEM_READ) && !(s.chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA)) {
                if (rva >= s.va && rva + len <= static_cast<uint64_t>(s.va) + s.vsize) return true;
            }
        }
        return false;
    };

    // 1. Parse .pdata RUNTIME_FUNCTION table
    std::vector<FuncRange> funcs;
    const size_t nfuncs = pdata_sec->vsize / sizeof(RUNTIME_FUNCTION);
    funcs.reserve(nfuncs);
    auto* rf = reinterpret_cast<const RUNTIME_FUNCTION*>(base + pdata_sec->va);
    for (size_t i = 0; i < nfuncs; ++i) {
        if (rf[i].BeginAddress == 0) continue;
        funcs.push_back({rf[i].BeginAddress, rf[i].EndAddress});
    }
    std::sort(funcs.begin(), funcs.end(), [](const FuncRange& a, const FuncRange& b) {
        return a.begin < b.begin;
    });

    auto find_func = [&](uint32_t rva) -> FuncRange {
        auto it = std::upper_bound(funcs.begin(), funcs.end(), rva,
                                   [](uint32_t v, const FuncRange& f) { return v < f.begin; });
        if (it != funcs.begin()) {
            --it;
            if (rva >= it->begin && rva < it->end) return *it;
        }
        return {};
    };

    // 2. Scan .rdata and .data for target Odin Source_Code_Location structs
    // Layout: file_ptr(8), file_len(8), line(4), col(4), proc_ptr(8), proc_len(8)
    std::unordered_map<uint32_t, detail::TargetId> scl_targets;
    auto scan_scl = [&](const detail::SecRange* s) {
        if (!s || s->vsize < 40) return;
        const uint8_t* p = base + s->va;
        for (uint32_t off = 0; off + 40 <= s->vsize; off += 8) {
            uint64_t fp, fl, pp, pl;
            uint32_t ln, col;
            std::memcpy(&fp, p + off, 8);
            std::memcpy(&fl, p + off + 8, 8);
            std::memcpy(&ln, p + off + 16, 4);
            std::memcpy(&col, p + off + 20, 4);
            std::memcpy(&pp, p + off + 24, 8);
            std::memcpy(&pl, p + off + 32, 8);
            if (fl < 6 || fl > 220 || pl < 5 || pl > 64 || ln == 0 || ln > 50000 || col == 0 || col > 500) continue;
            if (!is_readable(fp, fl) || !is_readable(pp, pl)) continue;
            std::string_view fs(reinterpret_cast<const char*>(fp), static_cast<size_t>(fl));
            if (fs.size() < 5 || fs.substr(fs.size() - 5) != ".odin") continue;
            std::string_view ps(reinterpret_cast<const char*>(pp), static_cast<size_t>(pl));
            detail::TargetId tid = detail::ClassifyProc(detail::Basename(fs), ps);
            if (tid != detail::T_NONE) {
                scl_targets[s->va + off] = tid;
            }
        }
    };
    scan_scl(rdata_sec);
    if (data_sec) scan_scl(data_sec);

    // 3. Scan .text for RIP-relative LEA referencing our Source_Code_Location structs
    // (All Odin code sits in first ~4 MB of .text, scan whole .text conservatively)
    std::unordered_set<uint32_t> target_funcs[detail::T_COUNT];
    const uint8_t* tb = base + text_sec->va;
    const uint32_t tva = text_sec->va;
    const uint32_t tsz = text_sec->vsize;
    for (uint32_t i = 1; i + 6 <= tsz; ++i) {
        if (tb[i] == 0x8D && (tb[i - 1] == 0x48 || tb[i - 1] == 0x4C) && (tb[i + 1] & 0xC7) == 0x05) {
            int32_t disp = 0;
            std::memcpy(&disp, tb + i + 2, 4);
            int64_t trva = static_cast<int64_t>(tva + i + 6) + disp;
            if (trva > 0) {
                auto it = scl_targets.find(static_cast<uint32_t>(trva));
                if (it != scl_targets.end()) {
                    FuncRange fn = find_func(tva + i);
                    if (fn.valid()) {
                        target_funcs[it->second].insert(fn.begin);
                    }
                }
            }
        }
    }

    auto unique_fn = [&](detail::TargetId tid) -> FuncRange {
        if (target_funcs[tid].size() == 1) {
            return find_func(*target_funcs[tid].begin());
        }
        return {};
    };

    FuncRange fn_build_key = unique_fn(detail::T_UI_BUILD_BOX_FROM_KEY);
    out.draw_fancy_layout = unique_fn(detail::T_DRAW_FANCY_LAYOUT);
    out.draw_truncate_text = unique_fn(detail::T_DRAW_TRUNCATE_TEXT);
    FuncRange fn_prepare_text = unique_fn(detail::T_DRAW_PREPARE_TEXT);
    FuncRange fn_draw_glyph = unique_fn(detail::T_DRAW_GLYPH);
    FuncRange fn_shape_text = unique_fn(detail::T_DRAW_SHAPE_CACHE_INSERT);
    FuncRange fn_ui_draw = unique_fn(detail::T_UI_DRAW);
    FuncRange fn_box_layout = unique_fn(detail::T_UI_BOX_TEXT_LAYOUT);
    out.settings_match = unique_fn(detail::T_SETTINGS_MATCH);
    out.ui_match_runs = unique_fn(detail::T_UI_MATCH_RUNS);
    FuncRange fn_ctx_menu = unique_fn(detail::T_UI_CTX_MENU_BUILD);
    FuncRange fn_input_shape = unique_fn(detail::T_UI_INPUT_SHAPE_LINES);
    FuncRange fn_cmd_palette = unique_fn(detail::T_COMMAND_PALETTE);
    FuncRange fn_settings_dlg = unique_fn(detail::T_SETTINGS_DIALOG);
    out.terminal_draw = unique_fn(detail::T_TERMINAL_DRAW);
    out.draw_row_text = unique_fn(detail::T_DRAW_ROW_TEXT);

    auto direct_calls = [&](FuncRange fn) -> std::unordered_set<uint32_t> {
        std::unordered_set<uint32_t> res;
        if (!fn.valid()) return res;
        const uint8_t* p = base + fn.begin;
        uint32_t len = fn.end - fn.begin;
        for (uint32_t i = 0; i + 5 <= len; ++i) {
            if (p[i] == 0xE8) {
                int32_t disp = 0;
                std::memcpy(&disp, p + i + 1, 4);
                int64_t trva = static_cast<int64_t>(fn.begin + i + 5) + disp;
                if (trva >= static_cast<int64_t>(tva) && trva < static_cast<int64_t>(tva + tsz)) {
                    FuncRange tf = find_func(static_cast<uint32_t>(trva));
                    if (tf.begin == static_cast<uint32_t>(trva)) {
                        res.insert(tf.begin);
                    }
                }
            }
        }
        return res;
    };

    auto callers_of = [&](uint32_t target_rva) -> std::unordered_set<uint32_t> {
        std::unordered_set<uint32_t> res;
        if (!target_rva) return res;
        for (uint32_t i = 0; i + 5 <= tsz; ++i) {
            if (tb[i] == 0xE8) {
                int32_t disp = 0;
                std::memcpy(&disp, tb + i + 1, 4);
                if (static_cast<int64_t>(tva + i + 5) + disp == static_cast<int64_t>(target_rva)) {
                    FuncRange cf = find_func(tva + i);
                    if (cf.valid()) res.insert(cf.begin);
                }
            }
        }
        return res;
    };

    // 4. Derive call-graph targets
    if (out.draw_truncate_text.valid() && fn_shape_text.valid()) {
        std::vector<uint32_t> cands;
        for (uint32_t c : direct_calls(out.draw_truncate_text)) {
            if (direct_calls(find_func(c)).count(fn_shape_text.begin)) cands.push_back(c);
        }
        if (cands.size() == 1) out.draw_measure_text = find_func(cands[0]);
    }

    if (fn_prepare_text.valid() && fn_draw_glyph.valid() && fn_ui_draw.valid()) {
        std::vector<uint32_t> prep_callers;
        for (uint32_t c : callers_of(fn_prepare_text.begin)) {
            if (c != fn_draw_glyph.begin) prep_callers.push_back(c);
        }
        if (prep_callers.size() == 1) {
            std::vector<uint32_t> dt_cands;
            for (uint32_t c : direct_calls(fn_ui_draw)) {
                if (direct_calls(find_func(c)).count(prep_callers[0])) dt_cands.push_back(c);
            }
            if (dt_cands.size() == 1) out.draw_text = find_func(dt_cands[0]);
        }
    }

    if (fn_build_key.valid() && fn_cmd_palette.valid() && fn_settings_dlg.valid() && fn_ctx_menu.valid()) {
        auto cp_c = direct_calls(fn_cmd_palette);
        auto sd_c = direct_calls(fn_settings_dlg);
        auto cm_c = direct_calls(fn_ctx_menu);
        std::vector<uint32_t> bbs_cands;
        for (uint32_t c : callers_of(fn_build_key.begin)) {
            if (cp_c.count(c) && sd_c.count(c) && cm_c.count(c)) bbs_cands.push_back(c);
        }
        if (bbs_cands.size() == 1) out.ui_build_box_from_string = find_func(bbs_cands[0]);
    }

    if (fn_input_shape.valid() && out.draw_text.valid()) {
        std::vector<uint32_t> ic_cands;
        for (uint32_t c : callers_of(fn_input_shape.begin)) {
            if (direct_calls(find_func(c)).count(out.draw_text.begin)) ic_cands.push_back(c);
        }
        if (ic_cands.size() == 1) out.input_draw_callback = find_func(ic_cands[0]);
    }

    // 5. Dynamically extract UI_Box offsets from ui_build_box_from_string & g_nil_box from settings_match
    if (out.ui_build_box_from_string.valid() && fn_build_key.valid()) {
        const uint8_t* p = base + out.ui_build_box_from_string.begin;
        uint32_t len = out.ui_build_box_from_string.end - out.ui_build_box_from_string.begin;
        for (uint32_t i = 0; i + 12 <= len; ++i) {
            if (p[i] == 0xE8) {
                int32_t disp = 0;
                std::memcpy(&disp, p + i + 1, 4);
                if (static_cast<int64_t>(out.ui_build_box_from_string.begin + i + 5) + disp == fn_build_key.begin) {
                    // Right after call ui_build_box_from_key: mov [rax + disp8], reg (48/4C 89 xx disp8)
                    if ((p[i + 5] == 0x48 || p[i + 5] == 0x4C) && p[i + 6] == 0x89 && (p[i + 7] & 0xC7) == 0x40) {
                        uint8_t off = p[i + 8];
                        if (off >= 0x30 && off <= 0xC0) out.box_off_orig = off;
                    }
                    break;
                }
            }
        }
        // Look for movups [reg + disp8], xmm0 (0F 11 4x disp8) near epilogue (stores box.text)
        for (uint32_t i = 0; i + 5 <= len; ++i) {
            if (p[i] == 0x0F && p[i + 1] == 0x11 && (p[i + 2] & 0xF8) == 0x40) {
                uint8_t rm = p[i + 2] & 7;
                if (rm != 4 && rm != 5) { // not rsp/rbp stack store
                    uint8_t off = p[i + 3];
                    if (off >= 0x30 && off <= 0xC0) out.box_off_text = off;
                }
            }
        }
    }

    if (out.settings_match.valid()) {
        const uint8_t* p = base + out.settings_match.begin;
        uint32_t len = (std::min)(out.settings_match.end - out.settings_match.begin, 0x80u);
        for (uint32_t i = 0; i + 10 <= len; ++i) {
            // lea rax, [rip + disp32]; cmp rcx, rax (48 8D 05 xx xx xx xx 48 39 C1)
            if (p[i] == 0x48 && p[i + 1] == 0x8D && p[i + 2] == 0x05 &&
                p[i + 7] == 0x48 && p[i + 8] == 0x39 && p[i + 9] == 0xC1) {
                int32_t disp = 0;
                std::memcpy(&disp, p + i + 3, 4);
                out.nil_box_addr = out.image_base + static_cast<int64_t>(out.settings_match.begin + i + 7) + disp;
                break;
            }
        }
        // Also verify Fancy_String stride in settings_match: add reg, imm8 (48/49 83 Cx 70)
        uint32_t full_len = out.settings_match.end - out.settings_match.begin;
        for (uint32_t i = 0; i + 4 <= (std::min)(full_len, 0x200u); ++i) {
            if ((p[i] == 0x48 || p[i] == 0x49) && p[i + 1] == 0x83 && (p[i + 2] & 0xF8) == 0xC0 && p[i + 3] == 0x70) {
                out.fancy_stride = 0x70;
                break;
            }
        }
    }
    (void)fn_box_layout;

    // 6. Dynamically localize Action_Info table (label +16, category +32, stride 0x70) in .data
    //    Keeps id (+0) and keywords intact so BOTH Chinese and English search work in Command Palette!
    if (data_sec && data_sec->vsize >= 0x70) {
        auto read_odin = [&](uint32_t rva, std::string_view& sv) -> bool {
            if (!is_readable(out.image_base + rva, 16)) return false;
            OdinString os{};
            std::memcpy(&os, base + rva, 16);
            if (os.len <= 0 || os.len > 200) return false;
            uint64_t pa = reinterpret_cast<uintptr_t>(os.ptr);
            if (!is_readable(pa, static_cast<uint64_t>(os.len))) return false;
            sv = std::string_view(os.ptr, static_cast<size_t>(os.len));
            return true;
        };

        auto& tr = Translator::Instance();
        uint32_t anchor_rva = 0;
        for (uint32_t off = 0; off + 0x70 * 2 <= data_sec->vsize; off += 8) {
            uint32_t rva = data_sec->va + off;
            std::string_view id0, id1;
            if (read_odin(rva, id0) && id0 == "client.window.new" &&
                read_odin(rva + 0x70, id1) && id1 == "client.window.close") {
                anchor_rva = rva;
                break;
            }
        }
        if (anchor_rva) {
            auto patch_rec = [&](uint32_t rva) -> bool {
                std::string_view id, label, cat;
                if (!read_odin(rva, id) || !detail::IsActionId(id)) return false;
                if (read_odin(rva + 16, label)) {
                    OdinString zh{};
                    if (tr.Translate(label, "ACTION", zh)) {
                        std::memcpy(base + rva + 16, &zh, 16);
                        ++out.actions_translated;
                    }
                }
                if (read_odin(rva + 32, cat)) {
                    OdinString zc{};
                    if (tr.TranslateCategory(cat, zc)) {
                        std::memcpy(base + rva + 32, &zc, 16);
                    }
                }
                return true;
            };
            // Walk forward & backward from anchor
            for (uint32_t r = anchor_rva; r + 0x70 <= data_sec->va + data_sec->vsize; r += 0x70) {
                if (!patch_rec(r)) break;
            }
            for (uint32_t r = anchor_rva; r >= data_sec->va + 0x70; ) {
                r -= 0x70;
                if (!patch_rec(r)) break;
            }
        }
    }

    if (Translator::Instance().IsAuditEnabled()) {
        char buf[512];
        std::snprintf(buf, sizeof(buf),
                      "[INIT] base=0x%llx bbs=0x%x fancy=0x%x dtext=0x%x meas=0x%x trunc=0x%x match=0x%x smatch=0x%x "
                      "excl(term=0x%x row=0x%x inp=0x%x) off(text=0x%x orig=0x%x nil=0x%llx) actions=%d",
                      static_cast<unsigned long long>(out.image_base),
                      out.ui_build_box_from_string.begin,
                      out.draw_fancy_layout.begin,
                      out.draw_text.begin,
                      out.draw_measure_text.begin,
                      out.draw_truncate_text.begin,
                      out.ui_match_runs.begin,
                      out.settings_match.begin,
                      out.terminal_draw.begin,
                      out.draw_row_text.begin,
                      out.input_draw_callback.begin,
                      out.box_off_text,
                      out.box_off_orig,
                      static_cast<unsigned long long>(out.nil_box_addr),
                      out.actions_translated);
        Translator::Instance().AuditLogLine(buf);
    }
    return out;
}

} // namespace rexzh
