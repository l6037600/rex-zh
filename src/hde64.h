#pragma once
// Compact, exact x86-64 instruction length disassembler for function prologues.
// Supports legacy prefixes, REX, 1/2/3-byte opcodes, VEX2/VEX3, ModRM/SIB/disp,
// immediates, and RIP-relative / relative branch detection.

#include <cstdint>
#include <cstddef>

namespace rexzh {

struct InsnInfo {
    uint8_t len = 0;
    bool valid = false;
    bool is_rip_rel = false;
    bool is_rel_branch = false;
    uint8_t disp_off = 0;
    uint8_t disp_size = 0;
};

inline bool DecodeX64(const uint8_t* p, size_t max_len, InsnInfo& out) {
    out = {};
    if (!p || max_len == 0) return false;
    size_t i = 0;
    bool op66 = false, op67 = false;
    uint8_t rex = 0;

    // 1. Legacy prefixes
    while (i < max_len && i < 15) {
        uint8_t b = p[i];
        if (b == 0xF0 || b == 0xF2 || b == 0xF3 ||
            b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 ||
            b == 0x64 || b == 0x65) {
            ++i;
        } else if (b == 0x66) {
            op66 = true; ++i;
        } else if (b == 0x67) {
            op67 = true; ++i;
        } else {
            break;
        }
    }
    if (i >= max_len) return false;

    // 2. REX prefix
    if ((p[i] & 0xF0) == 0x40) {
        rex = p[i++];
        if (i >= max_len) return false;
    }
    const bool rex_w = (rex & 0x08) != 0;

    uint8_t op = p[i++];
    bool has_modrm = false;
    uint8_t imm_size = 0;

    auto read_modrm_imm = [&](uint8_t& modrm_reg) -> bool {
        if (i >= max_len) return false;
        uint8_t modrm = p[i++];
        uint8_t mod = (modrm >> 6) & 3;
        uint8_t rm = modrm & 7;
        modrm_reg = (modrm >> 3) & 7;
        if (mod != 3 && rm == 4 && !op67) {
            if (i >= max_len) return false;
            uint8_t sib = p[i++];
            if (mod == 0 && (sib & 7) == 5) {
                if (i + 4 > max_len) return false;
                out.disp_off = static_cast<uint8_t>(i);
                out.disp_size = 4;
                i += 4;
                return true;
            }
        }
        if (mod == 0 && rm == 5) {
            if (i + 4 > max_len) return false;
            out.is_rip_rel = true;
            out.disp_off = static_cast<uint8_t>(i);
            out.disp_size = 4;
            i += 4;
        } else if (mod == 1) {
            if (i + 1 > max_len) return false;
            out.disp_off = static_cast<uint8_t>(i);
            out.disp_size = 1;
            i += 1;
        } else if (mod == 2) {
            if (i + 4 > max_len) return false;
            out.disp_off = static_cast<uint8_t>(i);
            out.disp_size = 4;
            i += 4;
        }
        return true;
    };

    // 3. Opcode decode
    if (op == 0x0F) {
        if (i >= max_len) return false;
        uint8_t op2 = p[i++];
        if (op2 == 0x38 || op2 == 0x3A) {
            if (i >= max_len) return false;
            ++i; // op3
            has_modrm = true;
            if (op2 == 0x3A) imm_size = 1;
        } else if ((op2 & 0xF0) == 0x80) {
            // Jcc rel32
            if (i + 4 > max_len) return false;
            out.is_rel_branch = true;
            out.disp_off = static_cast<uint8_t>(i);
            out.disp_size = 4;
            i += 4;
        } else if (op2 == 0x05 || op2 == 0x0B || op2 == 0x31 || op2 == 0x77 ||
                   op2 == 0xA0 || op2 == 0xA1 || op2 == 0xA2 || op2 == 0xA8 ||
                   op2 == 0xA9 || (op2 >= 0xC8 && op2 <= 0xCF)) {
            // no modrm, no imm
        } else {
            has_modrm = true;
            if (op2 == 0x70 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 ||
                op2 == 0xA4 || op2 == 0xAC || op2 == 0xBA || op2 == 0xC2 ||
                op2 == 0xC4 || op2 == 0xC5 || op2 == 0xC6) {
                imm_size = 1;
            }
        }
    } else if (op == 0xC5 || op == 0xC4) {
        // VEX2 / VEX3 (rare in Odin MSVC baseline, support just in case)
        uint8_t vlen = (op == 0xC5) ? 1 : 2;
        if (i + vlen + 1 > max_len) return false;
        uint8_t map = (op == 0xC4) ? (p[i] & 0x1F) : 1;
        i += vlen;
        uint8_t vop = p[i++];
        if (map == 1 && vop == 0x77) {
            // vzeroupper
        } else {
            has_modrm = true;
            if (map == 3 || vop == 0x70 || vop == 0x71 || vop == 0x72 || vop == 0x73 || vop == 0xC2 || vop == 0xC6) {
                imm_size = 1;
            }
        }
    } else if (op == 0xE8 || op == 0xE9) {
        if (i + 4 > max_len) return false;
        out.is_rel_branch = true;
        out.disp_off = static_cast<uint8_t>(i);
        out.disp_size = 4;
        i += 4;
    } else if (op == 0xEB || (op >= 0x70 && op <= 0x7F) || (op >= 0xE0 && op <= 0xE3)) {
        if (i + 1 > max_len) return false;
        out.is_rel_branch = true;
        out.disp_off = static_cast<uint8_t>(i);
        out.disp_size = 1;
        i += 1;
    } else if ((op >= 0x50 && op <= 0x5F) || op == 0x90 || op == 0x98 || op == 0x99 ||
               op == 0x9C || op == 0x9D || op == 0x9E || op == 0x9F ||
               op == 0xC3 || op == 0xC9 || op == 0xCB || op == 0xCC || op == 0xCF ||
               op == 0xF4 || op == 0xF5 || (op >= 0xF8 && op <= 0xFD) ||
               (op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF)) {
        // 1-byte no operands
    } else if (op >= 0xB0 && op <= 0xB7) {
        imm_size = 1;
    } else if (op >= 0xB8 && op <= 0xBF) {
        imm_size = rex_w ? 8 : (op66 ? 2 : 4);
    } else if (op == 0x6A || op == 0xA8 || op == 0xCD || op == 0xE4 || op == 0xE5 || op == 0xE6 || op == 0xE7 ||
               (op & 0xC7) == 0x04) {
        imm_size = 1;
    } else if (op == 0x68 || op == 0xA9 || (op & 0xC7) == 0x05) {
        imm_size = op66 ? 2 : 4;
    } else if (op == 0xC2 || op == 0xCA) {
        imm_size = 2;
    } else if (op == 0xC8) {
        imm_size = 3;
    } else if (op >= 0xA0 && op <= 0xA3) {
        imm_size = op67 ? 4 : 8;
    } else {
        has_modrm = true;
        if (op == 0x6B || op == 0x80 || op == 0x82 || op == 0x83 ||
            op == 0xC0 || op == 0xC1 || op == 0xC6) {
            imm_size = 1;
        } else if (op == 0x69 || op == 0x81 || op == 0xC7) {
            imm_size = op66 ? 2 : 4;
        } else if (op == 0xF6 || op == 0xF7) {
            uint8_t reg = 0;
            if (!read_modrm_imm(reg)) return false;
            has_modrm = false;
            if (reg == 0 || reg == 1) {
                imm_size = (op == 0xF6) ? 1 : (op66 ? 2 : 4);
            }
        }
    }

    if (has_modrm) {
        uint8_t reg = 0;
        if (!read_modrm_imm(reg)) return false;
    }
    if (i + imm_size > max_len || i + imm_size > 15) return false;
    i += imm_size;
    out.len = static_cast<uint8_t>(i);
    out.valid = true;
    return true;
}

} // namespace rexzh
