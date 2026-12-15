#pragma once
// Lightweight, self-contained x86-64 inline & IAT hook helper.
// Uses a single near-allocated relay/trampoline page (+/- 1.5 GB of target) so
// only a 5-byte E9 rel32 overwrite is needed at each function entry.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstring>
#include "hde64.h"

namespace rexzh {

class HookArena {
public:
    bool Init(uintptr_t hint_base) {
        if (base_) return true;
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        const uintptr_t gran = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000;
        const uintptr_t min_addr = (hint_base > 0x60000000ULL) ? (hint_base - 0x60000000ULL) : gran;
        const uintptr_t max_addr = hint_base + 0x60000000ULL;

        auto try_range = [&](uintptr_t start, uintptr_t end) -> uint8_t* {
            uintptr_t cur = (start + gran - 1) & ~(gran - 1);
            while (cur < end) {
                MEMORY_BASIC_INFORMATION mbi{};
                if (!VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi))) break;
                if (mbi.State == MEM_FREE && mbi.RegionSize >= gran) {
                    uintptr_t cand = (reinterpret_cast<uintptr_t>(mbi.BaseAddress) + gran - 1) & ~(gran - 1);
                    if (cand + 0x1000 <= reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize &&
                        cand >= min_addr && cand < max_addr) {
                        void* mem = VirtualAlloc(reinterpret_cast<void*>(cand), 0x10000,
                                                 MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                        if (mem) return static_cast<uint8_t*>(mem);
                    }
                }
                uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
                if (next <= cur) break;
                cur = (next + gran - 1) & ~(gran - 1);
            }
            return nullptr;
        };

        base_ = try_range(hint_base, max_addr);
        if (!base_) base_ = try_range(min_addr, hint_base);
        cap_ = base_ ? 0x10000 : 0;
        used_ = 0;
        return base_ != nullptr;
    }

    uint8_t* Alloc(size_t n) {
        n = (n + 15) & ~size_t(15);
        if (!base_ || used_ + n > cap_) return nullptr;
        uint8_t* p = base_ + used_;
        used_ += n;
        return p;
    }

    void FinalizeRX() {
        if (base_) {
            DWORD old = 0;
            VirtualProtect(base_, cap_, PAGE_EXECUTE_READ, &old);
            FlushInstructionCache(GetCurrentProcess(), base_, used_);
        }
    }

private:
    uint8_t* base_ = nullptr;
    size_t cap_ = 0;
    size_t used_ = 0;
};

inline bool IsNearRel32(uintptr_t from_next, uintptr_t to) {
    int64_t diff = static_cast<int64_t>(to) - static_cast<int64_t>(from_next);
    return diff >= -0x7FFFFFF0LL && diff <= 0x7FFFFFF0LL;
}

template <typename FnPtr>
inline bool InstallInlineHook(HookArena& arena, uintptr_t target_addr, FnPtr detour, FnPtr* out_orig) {
    if (!target_addr || !detour || !out_orig) return false;
    auto* target = reinterpret_cast<uint8_t*>(target_addr);

    // Reserve trampoline (up to 64 bytes) + relay (14 bytes)
    uint8_t* tramp = arena.Alloc(64);
    uint8_t* relay = arena.Alloc(16);
    if (!tramp || !relay) return false;

    const uintptr_t relay_addr = reinterpret_cast<uintptr_t>(relay);
    const uintptr_t tramp_addr = reinterpret_cast<uintptr_t>(tramp);
    if (!IsNearRel32(target_addr + 5, relay_addr)) return false;

    // Decode at least 5 bytes of complete instructions from target prologue
    size_t copied = 0;
    size_t tramp_pos = 0;
    while (copied < 5) {
        InsnInfo info{};
        if (!DecodeX64(target + copied, 32 - copied, info) || !info.valid) {
            return false;
        }
        if (info.is_rel_branch) {
            // Relocating short/near branches is unnecessary for standard Odin prologues; bail safely.
            return false;
        }
        if (tramp_pos + info.len + 16 > 64) return false;
        std::memcpy(tramp + tramp_pos, target + copied, info.len);
        if (info.is_rip_rel && info.disp_size == 4) {
            int32_t old_disp = 0;
            std::memcpy(&old_disp, target + copied + info.disp_off, 4);
            uintptr_t abs_dst = (target_addr + copied + info.len) + static_cast<int64_t>(old_disp);
            uintptr_t new_next = tramp_addr + tramp_pos + info.len;
            if (!IsNearRel32(new_next, abs_dst)) return false;
            int32_t new_disp = static_cast<int32_t>(static_cast<int64_t>(abs_dst) - static_cast<int64_t>(new_next));
            std::memcpy(tramp + tramp_pos + info.disp_off, &new_disp, 4);
        }
        copied += info.len;
        tramp_pos += info.len;
    }

    // Append absolute jmp back to target + copied: FF 25 00 00 00 00 <addr64>
    tramp[tramp_pos + 0] = 0xFF;
    tramp[tramp_pos + 1] = 0x25;
    uint32_t zero = 0;
    std::memcpy(tramp + tramp_pos + 2, &zero, 4);
    uintptr_t resume = target_addr + copied;
    std::memcpy(tramp + tramp_pos + 6, &resume, 8);

    // Write relay stub: FF 25 00 00 00 00 <detour64>
    relay[0] = 0xFF;
    relay[1] = 0x25;
    std::memcpy(relay + 2, &zero, 4);
    uintptr_t detour_addr = reinterpret_cast<uintptr_t>(detour);
    std::memcpy(relay + 6, &detour_addr, 8);

    // Expose trampoline BEFORE patching entry
    *out_orig = reinterpret_cast<FnPtr>(tramp);

    DWORD old_prot = 0;
    if (!VirtualProtect(target, copied, PAGE_EXECUTE_READWRITE, &old_prot)) {
        *out_orig = nullptr;
        return false;
    }
    uint8_t patch[16];
    std::memset(patch, 0x90, sizeof(patch));
    patch[0] = 0xE9;
    int32_t rel = static_cast<int32_t>(static_cast<int64_t>(relay_addr) - static_cast<int64_t>(target_addr + 5));
    std::memcpy(patch + 1, &rel, 4);
    std::memcpy(target, patch, copied);

    DWORD dummy = 0;
    VirtualProtect(target, copied, old_prot, &dummy);
    FlushInstructionCache(GetCurrentProcess(), target, copied);
    return true;
}

template <typename FnPtr>
inline bool PatchIAT(HMODULE mod, const char* dll_name, const char* func_name, FnPtr detour, FnPtr* out_orig) {
    if (!mod || !dll_name || !func_name || !detour) return false;
    auto* base = reinterpret_cast<uint8_t*>(mod);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress) return false;

    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; desc->Name; ++desc) {
        const char* cur_dll = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(cur_dll, dll_name) != 0) continue;

        auto* oft = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk));
        auto* ft = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk);
        for (; oft->u1.AddressOfData; ++oft, ++ft) {
            if (IMAGE_SNAP_BY_ORDINAL64(oft->u1.Ordinal)) continue;
            auto* ibn = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + oft->u1.AddressOfData);
            if (std::strcmp(ibn->Name, func_name) == 0) {
                if (out_orig) *out_orig = reinterpret_cast<FnPtr>(ft->u1.Function);
                DWORD old_prot = 0;
                if (!VirtualProtect(&ft->u1.Function, sizeof(void*), PAGE_READWRITE, &old_prot)) {
                    return false;
                }
                ft->u1.Function = reinterpret_cast<ULONGLONG>(detour);
                DWORD dummy = 0;
                VirtualProtect(&ft->u1.Function, sizeof(void*), old_prot, &dummy);
                return true;
            }
        }
    }
    return false;
}

} // namespace rexzh
