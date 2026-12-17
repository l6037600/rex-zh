#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <commdlg.h>
#include <intrin.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "hook.h"
#include "resolver.h"
#include "translator.h"

namespace {

using rexzh::OdinString;
using rexzh::Translator;

struct OdinSlice {
    uint8_t* data;
    int64_t len;
};

// ============================================================================
// Globals
// ============================================================================
HMODULE g_self_mod = nullptr;
uintptr_t g_self_base = 0;
uintptr_t g_self_end = 0;
wchar_t g_self_dir[MAX_PATH]{};

INIT_ONCE g_dwrite_once = INIT_ONCE_STATIC_INIT;
INIT_ONCE g_init_once = INIT_ONCE_STATIC_INIT;
std::atomic<bool> g_ready{false};
bool g_active = false;

rexzh::HookArena g_arena;
rexzh::ResolvedSymbols g_sym;

// Real System32\DWrite.dll forwarder
using FnDWriteCreateFactory = HRESULT(WINAPI*)(int, const GUID*, void**);
FnDWriteCreateFactory g_real_DWriteCreateFactory = nullptr;

// Original Odin function trampolines
using FnUiBuildBoxFromString = uint8_t*(__cdecl*)(OdinString* str, uint64_t flags, void* ctx);
using FnDrawFancyLayout = void*(__cdecl*)(void* sret, OdinSlice* strings, float max_width, void* allocator, void* ctx);
using FnDrawText = void(__cdecl*)(void* font_spec, float font_size, OdinString* text, uint64_t pos, void* color, uint64_t align, void* clip, void* ctx);
using FnDrawMeasureText = uint64_t(__cdecl*)(void* font_spec, float font_size, OdinString* text, void* ctx);
using FnDrawTruncateText = void*(__cdecl*)(void* sret, void* font_spec, OdinString* text, float max_width, OdinString* ellipsis, void* ctx);
using FnUiMatchRuns = void*(__cdecl*)(void* sret, OdinString* text, OdinString* query, void* a4, void* a5, void* a6, void* a7, void* ctx);
using FnSettingsMatch = uint8_t(__cdecl*)(uint8_t* box, OdinString* query_lower, void* ctx);

FnUiBuildBoxFromString g_orig_build_box = nullptr;
FnDrawFancyLayout g_orig_fancy_layout = nullptr;
FnDrawText g_orig_draw_text = nullptr;
FnDrawMeasureText g_orig_measure_text = nullptr;
FnDrawTruncateText g_orig_truncate_text = nullptr;
FnUiMatchRuns g_orig_match_runs = nullptr;
FnSettingsMatch g_orig_settings_match = nullptr;

// Original Win32 IAT pointers
using FnCreateWindowExW = decltype(&CreateWindowExW);
using FnSetWindowTextW = decltype(&SetWindowTextW);
using FnAppendMenuW = decltype(&AppendMenuW);
using FnInsertMenuItemW = decltype(&InsertMenuItemW);
using FnMessageBoxW = decltype(&MessageBoxW);
using FnShellNotifyIconW = decltype(&Shell_NotifyIconW);
using FnGetOpenFileNameW = decltype(&GetOpenFileNameW);
using FnWindowsCreateString = HRESULT(WINAPI*)(const wchar_t*, uint32_t, void**);

FnCreateWindowExW g_orig_CreateWindowExW = nullptr;
FnSetWindowTextW g_orig_SetWindowTextW = nullptr;
FnAppendMenuW g_orig_AppendMenuW = nullptr;
FnInsertMenuItemW g_orig_InsertMenuItemW = nullptr;
FnMessageBoxW g_orig_MessageBoxW = nullptr;
FnShellNotifyIconW g_orig_ShellNotifyIconW = nullptr;
FnGetOpenFileNameW g_orig_GetOpenFileNameW = nullptr;
FnWindowsCreateString g_orig_WindowsCreateString = nullptr;

// ============================================================================
// Helpers
// ============================================================================
inline bool IsValidOdinStr(const OdinString* s) noexcept {
    return s && s->ptr && s->len > 0 && s->len <= 4096;
}

inline bool TryTranslateOdin(const OdinString* in, const char* tag, OdinString& out) {
    if (!IsValidOdinStr(in)) return false;
    return Translator::Instance().Translate(
        std::string_view(in->ptr, static_cast<size_t>(in->len)), tag, out);
}

// ============================================================================
// Odin UI Hooks
// ============================================================================
uint8_t* __cdecl Hook_UiBuildBoxFromString(OdinString* str, uint64_t flags, void* ctx) {
    // Original computes UI_Key hash from the UNMODIFIED English string (including ##key),
    // stores original_string at box_off_orig, and display text at box_off_text when (flags & 1).
    uint8_t* box = g_orig_build_box(str, flags, ctx);
    if (box && (flags & 1ULL) && box != reinterpret_cast<uint8_t*>(g_sym.nil_box_addr)) {
        auto* disp = reinterpret_cast<OdinString*>(box + g_sym.box_off_text);
        OdinString zh{};
        if (TryTranslateOdin(disp, "BOX", zh)) {
            *disp = zh;
        }
    }
    return box;
}

void* __cdecl Hook_DrawFancyLayout(void* sret, OdinSlice* strings, float max_width, void* allocator, void* ctx) {
    if (!strings || !strings->data || strings->len <= 0 || strings->len > 128) {
        return g_orig_fancy_layout(sret, strings, max_width, allocator, ctx);
    }
    const size_t n = static_cast<size_t>(strings->len);
    const size_t stride = g_sym.fancy_stride;

    // Fast path for single Fancy_String (95%+ of calls)
    if (n == 1) {
        auto* s0 = reinterpret_cast<const OdinString*>(strings->data);
        OdinString zh{};
        if (TryTranslateOdin(s0, "FANCY", zh)) {
            alignas(16) uint8_t local_run[0x80];
            if (stride <= sizeof(local_run)) {
                std::memcpy(local_run, strings->data, stride);
                std::memcpy(local_run, &zh, sizeof(OdinString));
                OdinSlice local_slice{local_run, 1};
                return g_orig_fancy_layout(sret, &local_slice, max_width, allocator, ctx);
            }
        }
        return g_orig_fancy_layout(sret, strings, max_width, allocator, ctx);
    }

    // Multi-run Fancy_String: check if any run translates or if uniform-style joined string translates.
    if (stride > 0x80) {
        return g_orig_fancy_layout(sret, strings, max_width, allocator, ctx);
    }

    // Check if all runs have identical style bytes [16..stride)
    bool uniform_style = true;
    for (size_t i = 1; i < n; ++i) {
        if (std::memcmp(strings->data + 16, strings->data + i * stride + 16, stride - 16) != 0) {
            uniform_style = false;
            break;
        }
    }
    if (uniform_style) {
        std::string joined;
        joined.reserve(128);
        for (size_t i = 0; i < n; ++i) {
            auto* si = reinterpret_cast<const OdinString*>(strings->data + i * stride);
            if (IsValidOdinStr(si)) joined.append(si->ptr, static_cast<size_t>(si->len));
        }
        OdinString zh{};
        if (Translator::Instance().Translate(joined, "FANCY_J", zh)) {
            alignas(16) uint8_t local_run[0x80];
            std::memcpy(local_run, strings->data, stride);
            std::memcpy(local_run, &zh, sizeof(OdinString));
            OdinSlice local_slice{local_run, 1};
            return g_orig_fancy_layout(sret, &local_slice, max_width, allocator, ctx);
        }
    }

    // Otherwise translate each run individually while preserving every run's distinct color/font/style!
    alignas(16) uint8_t stack_buf[32 * 0x80];
    std::vector<uint8_t> heap_buf;
    uint8_t* copy = stack_buf;
    if (n > 32) {
        heap_buf.resize(n * stride);
        copy = heap_buf.data();
    }
    bool any_changed = false;
    bool copied = false;
    for (size_t i = 0; i < n; ++i) {
        auto* si = reinterpret_cast<const OdinString*>(strings->data + i * stride);
        OdinString zh{};
        if (TryTranslateOdin(si, "FANCY_R", zh)) {
            if (!copied) {
                std::memcpy(copy, strings->data, n * stride);
                copied = true;
            }
            std::memcpy(copy + i * stride, &zh, sizeof(OdinString));
            any_changed = true;
        }
    }
    if (any_changed) {
        OdinSlice local_slice{copy, static_cast<int64_t>(n)};
        return g_orig_fancy_layout(sret, &local_slice, max_width, allocator, ctx);
    }
    return g_orig_fancy_layout(sret, strings, max_width, allocator, ctx);
}

void __cdecl Hook_DrawText(void* font_spec, float font_size, OdinString* text, uint64_t pos,
                           void* color, uint64_t align, void* clip, void* ctx) {
    // NEVER translate user-typed text drawn by the Input widget!
    uintptr_t ret = reinterpret_cast<uintptr_t>(_ReturnAddress());
    if (!g_sym.input_draw_callback.contains_addr(g_sym.image_base, ret)) {
        OdinString zh{};
        if (TryTranslateOdin(text, "DRAW", zh)) {
            g_orig_draw_text(font_spec, font_size, &zh, pos, color, align, clip, ctx);
            return;
        }
    }
    g_orig_draw_text(font_spec, font_size, text, pos, color, align, clip, ctx);
}

uint64_t __cdecl Hook_DrawMeasureText(void* font_spec, float font_size, OdinString* text, void* ctx) {
    // NEVER translate terminal row measurement or user-typed input measurement!
    uintptr_t ret = reinterpret_cast<uintptr_t>(_ReturnAddress());
    if (!g_sym.draw_row_text.contains_addr(g_sym.image_base, ret) &&
        !g_sym.terminal_draw.contains_addr(g_sym.image_base, ret) &&
        !g_sym.input_draw_callback.contains_addr(g_sym.image_base, ret)) {
        OdinString zh{};
        if (TryTranslateOdin(text, "MEAS", zh)) {
            return g_orig_measure_text(font_spec, font_size, &zh, ctx);
        }
    }
    return g_orig_measure_text(font_spec, font_size, text, ctx);
}

void* __cdecl Hook_DrawTruncateText(void* sret, void* font_spec, OdinString* text, float max_width,
                                    OdinString* ellipsis, void* ctx) {
    OdinString zh{};
    if (TryTranslateOdin(text, "TRUNC", zh)) {
        return g_orig_truncate_text(sret, font_spec, &zh, max_width, ellipsis, ctx);
    }
    return g_orig_truncate_text(sret, font_spec, text, max_width, ellipsis, ctx);
}

void* __cdecl Hook_UiMatchRuns(void* sret, OdinString* text, OdinString* query,
                               void* a4, void* a5, void* a6, void* a7, void* ctx) {
    // Translate text BEFORE fuzzy highlight splits it into colored runs!
    OdinString zh{};
    if (TryTranslateOdin(text, "MATCH", zh)) {
        return g_orig_match_runs(sret, &zh, query, a4, a5, a6, a7, ctx);
    }
    return g_orig_match_runs(sret, text, query, a4, a5, a6, a7, ctx);
}

uint8_t __cdecl Hook_SettingsMatch(uint8_t* root, OdinString* query_lower, void* ctx) {
    // 1. Original searches box.text (now Chinese!) and box.fancy_strings (English/Chinese).
    uint8_t res = g_orig_settings_match(root, query_lower, ctx);
    if (res || !root || !IsValidOdinStr(query_lower) || !g_sym.nil_box_addr) return res;

    // 2. Bilingual fallback: walk UI_Box subtree checking box.original_string (English!)
    //    AND translated box.fancy_strings (so Chinese queries also match rich descriptions!).
    const std::string_view q(query_lower->ptr, static_cast<size_t>(query_lower->len));
    auto* nil_box = reinterpret_cast<uint8_t*>(g_sym.nil_box_addr);
    uint8_t* cur = root;
    int guard = 0;
    while (cur && cur != nil_box && guard++ < 4096) {
        // Check original_string (strip ##key suffix before matching)
        auto* orig = reinterpret_cast<const OdinString*>(cur + g_sym.box_off_orig);
        if (IsValidOdinStr(orig)) {
            std::string_view os(orig->ptr, static_cast<size_t>(orig->len));
            size_t hash = os.find("##");
            if (hash != std::string_view::npos) os = os.substr(0, hash);
            if (!os.empty() && rexzh::ContainsCaseInsensitiveUtf8(os, q)) return 1;
        }
        // Check translated fancy_strings
        auto* fs = reinterpret_cast<const OdinSlice*>(cur + g_sym.box_off_fancy);
        if (fs->data && fs->len > 0 && fs->len <= 64) {
            for (int64_t i = 0; i < fs->len; ++i) {
                auto* rs = reinterpret_cast<const OdinString*>(fs->data + i * g_sym.fancy_stride);
                OdinString zh{};
                if (TryTranslateOdin(rs, "SMATCH", zh)) {
                    if (rexzh::ContainsCaseInsensitiveUtf8(std::string_view(zh.ptr, static_cast<size_t>(zh.len)), q)) {
                        return 1;
                    }
                }
            }
        }
        // Pre-order tree traversal: first -> next -> parent->next
        uint8_t* first = nullptr;
        std::memcpy(&first, cur + g_sym.box_off_first, sizeof(void*));
        if (first && first != nil_box) {
            cur = first;
            continue;
        }
        while (cur && cur != root && cur != nil_box) {
            uint8_t* next = nullptr;
            std::memcpy(&next, cur + g_sym.box_off_next, sizeof(void*));
            if (next && next != nil_box) {
                cur = next;
                goto next_node;
            }
            std::memcpy(&cur, cur + g_sym.box_off_parent, sizeof(void*));
        }
        break;
    next_node:;
    }
    return 0;
}

// ============================================================================
// Lazy Initialization (runs outside Loader Lock on first GUI/Tray/DWrite call!)
// ============================================================================
BOOL CALLBACK DoInitOnce(PINIT_ONCE, PVOID, PVOID*) {
    Translator::Instance().Init(g_self_base, g_self_end, g_self_dir);

    HMODULE exe = GetModuleHandleW(nullptr);
    g_sym = rexzh::ResolveRexSymbols(exe);
    if (g_sym.ok() && g_arena.Init(g_sym.image_base)) {
        if (g_sym.ui_build_box_from_string.valid()) {
            rexzh::InstallInlineHook(g_arena, g_sym.image_base + g_sym.ui_build_box_from_string.begin,
                                     &Hook_UiBuildBoxFromString, &g_orig_build_box);
        }
        if (g_sym.draw_fancy_layout.valid()) {
            rexzh::InstallInlineHook(g_arena, g_sym.image_base + g_sym.draw_fancy_layout.begin,
                                     &Hook_DrawFancyLayout, &g_orig_fancy_layout);
        }
        if (g_sym.draw_text.valid()) {
            rexzh::InstallInlineHook(g_arena, g_sym.image_base + g_sym.draw_text.begin,
                                     &Hook_DrawText, &g_orig_draw_text);
        }
        if (g_sym.draw_measure_text.valid()) {
            rexzh::InstallInlineHook(g_arena, g_sym.image_base + g_sym.draw_measure_text.begin,
                                     &Hook_DrawMeasureText, &g_orig_measure_text);
        }
        if (g_sym.draw_truncate_text.valid()) {
            rexzh::InstallInlineHook(g_arena, g_sym.image_base + g_sym.draw_truncate_text.begin,
                                     &Hook_DrawTruncateText, &g_orig_truncate_text);
        }
        if (g_sym.ui_match_runs.valid()) {
            rexzh::InstallInlineHook(g_arena, g_sym.image_base + g_sym.ui_match_runs.begin,
                                     &Hook_UiMatchRuns, &g_orig_match_runs);
        }
        if (g_sym.settings_match.valid()) {
            rexzh::InstallInlineHook(g_arena, g_sym.image_base + g_sym.settings_match.begin,
                                     &Hook_SettingsMatch, &g_orig_settings_match);
        }
        g_arena.FinalizeRX();
    }
    g_ready.store(true, std::memory_order_release);
    return TRUE;
}

inline void EnsureInitialized() {
    if (!g_ready.load(std::memory_order_acquire)) {
        InitOnceExecuteOnce(&g_init_once, DoInitOnce, nullptr, nullptr);
    }
}

BOOL CALLBACK LoadRealDWriteOnce(PINIT_ONCE, PVOID, PVOID*) {
    wchar_t sysdir[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sysdir, MAX_PATH);
    if (n > 0 && n < MAX_PATH - 16) {
        std::wstring path = std::wstring(sysdir, n) + L"\\DWrite.dll";
        HMODULE real = LoadLibraryW(path.c_str());
        if (real) {
            g_real_DWriteCreateFactory = reinterpret_cast<FnDWriteCreateFactory>(
                GetProcAddress(real, "DWriteCreateFactory"));
        }
    }
    return TRUE;
}

// ============================================================================
// Native Win32 IAT Hooks (Tray Menu, Window Titles, MessageBox, File Picker, Toast XML)
// ============================================================================
HWND WINAPI Hook_CreateWindowExW(DWORD ex, LPCWSTR cls, LPCWSTR name, DWORD style,
                                 int x, int y, int w, int h, HWND parent, HMENU menu,
                                 HINSTANCE inst, LPVOID param) {
    EnsureInitialized();
    std::wstring tr;
    if (name && name[0] && Translator::Instance().TranslateWide(name, false, "WIN_TITLE", tr)) {
        return g_orig_CreateWindowExW(ex, cls, tr.c_str(), style, x, y, w, h, parent, menu, inst, param);
    }
    return g_orig_CreateWindowExW(ex, cls, name, style, x, y, w, h, parent, menu, inst, param);
}

BOOL WINAPI Hook_SetWindowTextW(HWND hwnd, LPCWSTR text) {
    EnsureInitialized();
    std::wstring tr;
    if (text && text[0] && Translator::Instance().TranslateWide(text, false, "WIN_TEXT", tr)) {
        return g_orig_SetWindowTextW(hwnd, tr.c_str());
    }
    return g_orig_SetWindowTextW(hwnd, text);
}

BOOL WINAPI Hook_AppendMenuW(HMENU menu, UINT flags, UINT_PTR id, LPCWSTR item) {
    EnsureInitialized();
    if (!(flags & (MF_BITMAP | MF_OWNERDRAW | MF_SEPARATOR)) && item && item[0]) {
        std::wstring tr;
        if (Translator::Instance().TranslateMenuWide(item, "MENU_W", tr)) {
            return g_orig_AppendMenuW(menu, flags, id, tr.c_str());
        }
    }
    return g_orig_AppendMenuW(menu, flags, id, item);
}

BOOL WINAPI Hook_InsertMenuItemW(HMENU menu, UINT item, BOOL by_pos, LPCMENUITEMINFOW lpmi) {
    EnsureInitialized();
    if (lpmi && lpmi->cbSize >= offsetof(MENUITEMINFOW, hbmpChecked) &&
        (lpmi->fMask & (MIIM_STRING | MIIM_TYPE)) &&
        lpmi->dwTypeData && lpmi->dwTypeData[0] &&
        !(lpmi->fType & (MFT_BITMAP | MFT_SEPARATOR | MFT_OWNERDRAW))) {
        std::wstring tr;
        if (Translator::Instance().TranslateMenuWide(lpmi->dwTypeData, "MENU_I", tr)) {
            MENUITEMINFOW copy = *lpmi;
            copy.dwTypeData = tr.data();
            copy.cch = static_cast<UINT>(tr.size());
            return g_orig_InsertMenuItemW(menu, item, by_pos, &copy);
        }
    }
    return g_orig_InsertMenuItemW(menu, item, by_pos, lpmi);
}

int WINAPI Hook_MessageBoxW(HWND hwnd, LPCWSTR text, LPCWSTR caption, UINT type) {
    EnsureInitialized();
    std::wstring tr_text, tr_cap;
    LPCWSTR t = text;
    LPCWSTR c = caption;
    if (text && text[0] && Translator::Instance().TranslateWide(text, false, "MSGBOX", tr_text)) t = tr_text.c_str();
    if (caption && caption[0] && Translator::Instance().TranslateWide(caption, false, "MSGBOX_C", tr_cap)) c = tr_cap.c_str();
    return g_orig_MessageBoxW(hwnd, t, c, type);
}

BOOL WINAPI Hook_ShellNotifyIconW(DWORD msg, PNOTIFYICONDATAW data) {
    EnsureInitialized();
    if (data && data->cbSize >= offsetof(NOTIFYICONDATAW, szTip) + 2 && (msg == NIM_ADD || msg == NIM_MODIFY)) {
        bool changed = false;
        NOTIFYICONDATAW copy{};
        const size_t csz = (data->cbSize < sizeof(copy)) ? data->cbSize : sizeof(copy);
        std::memcpy(&copy, data, csz);
        if ((copy.uFlags & NIF_TIP) && copy.szTip[0]) {
            std::wstring tr;
            if (Translator::Instance().TranslateWide(copy.szTip, false, "TRAY_TIP", tr)) {
                wcsncpy_s(copy.szTip, tr.c_str(), _TRUNCATE);
                changed = true;
            }
        }
        if ((copy.uFlags & NIF_INFO) && csz >= offsetof(NOTIFYICONDATAW, dwInfoFlags)) {
            std::wstring tr;
            if (copy.szInfo[0] && Translator::Instance().TranslateWide(copy.szInfo, false, "TRAY_INFO", tr)) {
                wcsncpy_s(copy.szInfo, tr.c_str(), _TRUNCATE);
                changed = true;
            }
            if (copy.szInfoTitle[0] && Translator::Instance().TranslateWide(copy.szInfoTitle, false, "TRAY_TITLE", tr)) {
                wcsncpy_s(copy.szInfoTitle, tr.c_str(), _TRUNCATE);
                changed = true;
            }
        }
        if (changed) {
            return g_orig_ShellNotifyIconW(msg, &copy);
        }
    }
    return g_orig_ShellNotifyIconW(msg, data);
}

BOOL WINAPI Hook_GetOpenFileNameW(LPOPENFILENAMEW ofn) {
    EnsureInitialized();
    if (ofn && ofn->lpstrTitle && ofn->lpstrTitle[0]) {
        std::wstring tr_title;
        if (Translator::Instance().TranslateWide(ofn->lpstrTitle, false, "FILE_DLG", tr_title)) {
            OPENFILENAMEW copy = *ofn;
            copy.lpstrTitle = tr_title.c_str();
            return g_orig_GetOpenFileNameW(&copy);
        }
    }
    return g_orig_GetOpenFileNameW(ofn);
}

HRESULT WINAPI Hook_WindowsCreateString(const wchar_t* src, uint32_t len, void** hstr) {
    if (g_ready.load(std::memory_order_acquire) && src && len >= 20 && len <= 4096 && src[0] == L'<') {
        std::wstring_view sv(src, len);
        if (sv.rfind(L"<toast ", 0) == 0) {
            std::wstring tr;
            if (Translator::Instance().TranslateToastXml(sv, tr)) {
                return g_orig_WindowsCreateString(tr.c_str(), static_cast<uint32_t>(tr.size()), hstr);
            }
        }
    }
    return g_orig_WindowsCreateString(src, len, hstr);
}

bool IsHostRexClient() {
    wchar_t path[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    const wchar_t* base = path;
    for (DWORD i = 0; i < n; ++i) {
        if (path[i] == L'\\' || path[i] == L'/') base = path + i + 1;
    }
    // rexapp.exe is the Windows client since 0.1.1-preview.54.
    // rex.exe is the older GUI. The server is also rex.exe now, but it does not import DWrite.
    return _wcsicmp(base, L"rexapp.exe") == 0 || _wcsicmp(base, L"rex.exe") == 0;
}

bool IsDisabledByEnv() {
    wchar_t buf[8]{};
    DWORD n = GetEnvironmentVariableW(L"REX_ZH_DISABLE", buf, 8);
    return n > 0 && buf[0] != L'0';
}

} // namespace

// ============================================================================
// Single Export: DWriteCreateFactory (transparent forwarder to System32\DWrite.dll)
// ============================================================================
extern "C" HRESULT WINAPI DWriteCreateFactory(int factoryType, const GUID* iid, void** factory) {
    InitOnceExecuteOnce(&g_dwrite_once, LoadRealDWriteOnce, nullptr, nullptr);
    if (g_active) {
        EnsureInitialized();
    }
    if (!g_real_DWriteCreateFactory) {
        return E_FAIL;
    }
    return g_real_DWriteCreateFactory(factoryType, iid, factory);
}

// ============================================================================
// DllMain: ultra-fast (< 0.05 ms), Loader-Lock-safe IAT hook setup only!
// ============================================================================
BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        g_self_mod = hModule;

        // Record our own module bounds for 2ns already-translated fast skip
        g_self_base = reinterpret_cast<uintptr_t>(hModule);
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hModule);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(g_self_base + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                g_self_end = g_self_base + nt->OptionalHeader.SizeOfImage;
            }
        }
        DWORD dn = GetModuleFileNameW(hModule, g_self_dir, MAX_PATH);
        if (dn > 0 && dn < MAX_PATH) {
            for (DWORD i = dn; i > 0; --i) {
                if (g_self_dir[i - 1] == L'\\' || g_self_dir[i - 1] == L'/') {
                    g_self_dir[i - 1] = L'\0';
                    break;
                }
            }
        }

        if (IsHostRexClient() && !IsDisabledByEnv()) {
            g_active = true;
            HMODULE exe = GetModuleHandleW(nullptr);
            rexzh::PatchIAT(exe, "USER32.dll", "CreateWindowExW", &Hook_CreateWindowExW, &g_orig_CreateWindowExW);
            rexzh::PatchIAT(exe, "USER32.dll", "SetWindowTextW", &Hook_SetWindowTextW, &g_orig_SetWindowTextW);
            rexzh::PatchIAT(exe, "USER32.dll", "AppendMenuW", &Hook_AppendMenuW, &g_orig_AppendMenuW);
            rexzh::PatchIAT(exe, "USER32.dll", "InsertMenuItemW", &Hook_InsertMenuItemW, &g_orig_InsertMenuItemW);
            rexzh::PatchIAT(exe, "USER32.dll", "MessageBoxW", &Hook_MessageBoxW, &g_orig_MessageBoxW);
            rexzh::PatchIAT(exe, "SHELL32.dll", "Shell_NotifyIconW", &Hook_ShellNotifyIconW, &g_orig_ShellNotifyIconW);
            rexzh::PatchIAT(exe, "COMDLG32.dll", "GetOpenFileNameW", &Hook_GetOpenFileNameW, &g_orig_GetOpenFileNameW);
            rexzh::PatchIAT(exe, "api-ms-win-core-winrt-string-l1-1-0.dll", "WindowsCreateString",
                            &Hook_WindowsCreateString, &g_orig_WindowsCreateString);
        }
    }
    return TRUE;
}
