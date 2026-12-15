# -*- coding: utf-8 -*-
"""Compile catalog/zh-CN.json into src/catalog_data.h (MSVC-safe UTF-8 byte literals)."""
import json
import re
from pathlib import Path

import sys

ROOT = Path(__file__).resolve().parent.parent
CAT_PATH = ROOT / "catalog" / "zh-CN.json"
OUT_PATH = Path(sys.argv[1]) if len(sys.argv) > 1 else (ROOT / "build" / "catalog_data.h")
OUT_PATH.parent.mkdir(parents=True, exist_ok=True)


def norm_key(s: str) -> str:
    return (
        s.replace("\u2019", "'")
        .replace("\u2018", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2026", "...")
    )


def c_bytes(s: str) -> tuple[str, int]:
    b = s.encode("utf-8")
    parts = []
    for byte in b:
        if 0x20 <= byte <= 0x7E and byte not in (ord("\\"), ord('"'), ord("?")):
            parts.append(chr(byte))
        else:
            parts.append(f"\\x{byte:02x}")
    # Split carefully so \xNN isn't merged with following hex digit
    out = []
    for i, p in enumerate(parts):
        out.append(p)
        if p.startswith("\\x") and i + 1 < len(parts) and parts[i + 1] in "0123456789abcdefABCDEF":
            out.append('""')
    return '"' + "".join(out) + '"', len(b)


def parse_template(tmpl: str):
    """Parse 'Foo {0} bar {#1} baz' into segments: (is_slot, is_num, slot_idx, literal)."""
    segs = []
    pos = 0
    for m in re.finditer(r"\{(#?)(\d+)\}", tmpl):
        if m.start() > pos:
            segs.append((False, False, 0, tmpl[pos : m.start()]))
        segs.append((True, m.group(1) == "#", int(m.group(2)), ""))
        pos = m.end()
    if pos < len(tmpl):
        segs.append((False, False, 0, tmpl[pos:]))
    return segs


def main():
    cat = json.loads(CAT_PATH.read_text(encoding="utf-8"))

    # Build deduplicated normalized exact map (preserve raw + normalized variants)
    exact_pairs = {}
    for k, v in cat["exact"].items():
        if not k or not v or k == v:
            continue
        nk = norm_key(k)
        exact_pairs[nk] = v
        if k != nk:
            exact_pairs[k] = v

    # Categories & value tokens
    categories = [(k, v) for k, v in sorted(cat["categories"].items()) if k and v]
    value_tokens = [(norm_key(k), v) for k, v in sorted(cat["value_tokens"].items()) if k and v]

    # Patterns (normalized template)
    patterns = []
    seen_t = set()
    for tmpl, repl in cat["patterns"]:
        nt = norm_key(tmpl)
        if nt in seen_t or not nt or not repl:
            continue
        seen_t.add(nt)
        t_segs = parse_template(nt)
        r_segs = parse_template(repl)
        # Skip patterns without any slot (should be in exact)
        if not any(s[0] for s in t_segs):
            exact_pairs.setdefault(nt, repl)
            continue
        patterns.append((nt, t_segs, r_segs))

    lines = [
        "#pragma once",
        "#include <cstdint>",
        "#include <cstddef>",
        "",
        "namespace rexzh::data {",
        "",
        "struct StrPair {",
        "    const char* key;",
        "    uint16_t key_len;",
        "    const char* val;",
        "    uint16_t val_len;",
        "};",
        "",
        "struct PatSeg {",
        "    uint8_t is_slot;",
        "    uint8_t is_num;",
        "    uint8_t slot_idx;",
        "    const char* lit;",
        "    uint16_t lit_len;",
        "};",
        "",
        "struct PatternDef {",
        "    uint8_t first_char; // 0 if starts with slot or non-ASCII",
        "    uint16_t tmpl_off;",
        "    uint8_t tmpl_cnt;",
        "    uint16_t repl_off;",
        "    uint8_t repl_cnt;",
        "};",
        "",
    ]

    def emit_pairs(name, pairs):
        lines.append(f"inline constexpr StrPair {name}[] = {{")
        for k, v in pairs:
            kl, kn = c_bytes(k)
            vl, vn = c_bytes(v)
            lines.append(f"    {{{kl}, {kn}, {vl}, {vn}}},")
        lines.append("};")
        lines.append("")

    emit_pairs("kCategories", categories)
    emit_pairs("kValueTokens", value_tokens)
    emit_pairs("kExact", sorted(exact_pairs.items(), key=lambda kv: kv[0]))

    # Flatten pattern segments
    all_t_segs = []
    all_r_segs = []
    pat_defs = []
    for nt, t_segs, r_segs in patterns:
        t_off = len(all_t_segs)
        all_t_segs.extend(t_segs)
        r_off = len(all_r_segs)
        all_r_segs.extend(r_segs)
        fc = 0
        if not t_segs[0][0] and t_segs[0][3]:
            b0 = t_segs[0][3].encode("utf-8")[0]
            if b0 < 128:
                fc = b0
        pat_defs.append((fc, t_off, len(t_segs), r_off, len(r_segs)))

    lines.append("inline constexpr PatSeg kTmplSegs[] = {")
    for is_slot, is_num, slot_idx, lit in all_t_segs:
        ll, ln = c_bytes(lit)
        lines.append(f"    {{{int(is_slot)}, {int(is_num)}, {slot_idx}, {ll}, {ln}}},")
    lines.append("};")
    lines.append("")

    lines.append("inline constexpr PatSeg kReplSegs[] = {")
    for is_slot, is_num, slot_idx, lit in all_r_segs:
        ll, ln = c_bytes(lit)
        lines.append(f"    {{{int(is_slot)}, {int(is_num)}, {slot_idx}, {ll}, {ln}}},")
    lines.append("};")
    lines.append("")

    lines.append("inline constexpr PatternDef kPatterns[] = {")
    for fc, t_off, t_cnt, r_off, r_cnt in pat_defs:
        lines.append(f"    {{{fc}, {t_off}, {t_cnt}, {r_off}, {r_cnt}}},")
    lines.append("};")
    lines.append("")
    lines.append("} // namespace rexzh::data")
    lines.append("")

    OUT_PATH.write_text("\n".join(lines), encoding="utf-8")
    print(f"Generated {OUT_PATH}: exact={len(exact_pairs)}, patterns={len(pat_defs)}, cats={len(categories)}, tokens={len(value_tokens)}")


if __name__ == "__main__":
    main()
