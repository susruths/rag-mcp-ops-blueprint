"""Deterministic parsers for dumpbin.exe and cdb.exe outputs.

All functions in this module are pure (string -> structured dict/list) so they
can be unit-tested on Linux CI without Windows Debugging Tools installed.
"""

from __future__ import annotations

import re
from typing import Any

# PE section characteristic flags
SCN_CODE = 0x00000020
SCN_INIT_DATA = 0x00000040
SCN_UNINIT_DATA = 0x00000080
SCN_DISCARDABLE = 0x02000000  # INIT section — freed after DriverEntry returns

# Control Flow Guard / load-config flag bits
GUARD_FLAGS: dict[int, str] = {
    0x00000100: "CF instrumented",
    0x00000400: "FID table present",
    0x00001000: "Delay-load IAT protected",
    0x00010000: "LongJmp table present",
    0x00100000: "Retpoline present",
    0x00400000: "EH Continuation table present (/guard:ehcont)",
    0x00800000: "XFG enabled",
}


def classify_section_residence(name: str, flags: int) -> str:
    """Classify a PE section as Resident, Pageable, or Discarded."""
    if name.upper().startswith("INIT") or (flags & SCN_DISCARDABLE):
        return "Discarded"
    if name.upper().startswith("PAGE"):
        return "Pageable"
    return "Resident"


def classify_section_type(flags: int) -> str:
    """Classify a PE section as Code, Data, or Other."""
    if flags & SCN_CODE:
        return "Code"
    if flags & (SCN_INIT_DATA | SCN_UNINIT_DATA):
        return "Data"
    return "Other"


def parse_sections(output: str) -> list[dict[str, Any]]:
    """Parse PE section headers from `dumpbin /headers` or WinDbg `!dh` output."""
    sections: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None

    def _finalize(sec: dict[str, Any] | None) -> None:
        if not sec or not sec.get("name"):
            return
        raw_size = int(sec["raw_size"])
        virt_size = int(sec["virtual_size"])
        sec["bss_size"] = max(0, virt_size - raw_size) if raw_size > 0 else 0
        sec["type"] = classify_section_type(sec["flags"])
        sec["residence"] = classify_section_residence(sec["name"], sec["flags"])
        sections.append(sec)

    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        if "SECTION HEADER #" in line:
            _finalize(cur)
            cur = {
                "name": "",
                "virtual_size": 0,
                "virtual_address": 0,
                "raw_size": 0,
                "flags": 0,
            }
        elif cur is not None:
            if not cur["name"] and (m := re.match(r"^\s+(\S+)\s+name\s*$", line)):
                cur["name"] = m.group(1)
            elif m := re.match(r"^\s+([0-9A-Fa-f]+)\s+virtual size\s*$", line):
                cur["virtual_size"] = int(m.group(1), 16)
            elif m := re.match(r"^\s+([0-9A-Fa-f]+)\s+virtual address", line):
                cur["virtual_address"] = int(m.group(1), 16)
            elif m := re.match(r"^\s+([0-9A-Fa-f]+)\s+size of raw data\s*$", line):
                cur["raw_size"] = int(m.group(1), 16)
            elif m := re.match(r"^([0-9A-Fa-f]{8})\s+flags\s*$", line.strip()):
                cur["flags"] = int(m.group(1), 16)

    _finalize(cur)
    return sections


def summarize_sections(sections: list[dict[str, Any]]) -> dict[str, int]:
    """Roll up Resident/Pageable/Discarded totals and BSS gap across sections."""
    totals = {
        "resident_code": 0,
        "pageable_code": 0,
        "discarded_code": 0,
        "resident_data": 0,
        "pageable_data": 0,
        "resident_data_bss": 0,
    }
    for sec in sections:
        res = sec.get("residence") or classify_section_residence(
            sec["name"], sec["flags"]
        )
        sec_type = sec.get("type") or classify_section_type(sec["flags"])
        vsize = int(sec["virtual_size"])
        rsize = int(sec["raw_size"])

        if res == "Resident":
            if sec_type == "Code":
                totals["resident_code"] += vsize
            else:
                totals["resident_data"] += vsize
                if rsize > 0 and vsize > rsize:
                    totals["resident_data_bss"] += vsize - rsize
        elif res == "Pageable":
            if sec_type == "Code":
                totals["pageable_code"] += vsize
            else:
                totals["pageable_data"] += vsize
        elif res == "Discarded":
            totals["discarded_code"] += vsize

    return totals


def parse_load_config(output: str) -> dict[str, Any]:
    """Extract security cookie, SEH count, guard flags, and EHCONT metadata."""
    result: dict[str, Any] = {
        "has_security_cookie": False,
        "seh_handler_count": 0,
        "guard_flags_hex": "",
        "guard_flag_names": [],
        "ehcont_rva": "",
        "ehcont_count": 0,
        "has_ehcont": False,
    }

    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        if m := re.search(r"([0-9A-Fa-f]{8,16})\s+Security Cookie", line):
            result["has_security_cookie"] = not bool(re.fullmatch(r"0+", m.group(1)))
        if m := re.search(r"(\d+)\s+SEH Handler", line):
            result["seh_handler_count"] = int(m.group(1))
        if m := re.search(r"([0-9A-Fa-f]{8})\s+Guard Flags", line):
            flag_hex = m.group(1)
            flag_val = int(flag_hex, 16)
            result["guard_flags_hex"] = flag_hex
            result["guard_flag_names"] = [
                label for bit, label in GUARD_FLAGS.items() if flag_val & bit
            ]
            result["has_ehcont"] = bool(flag_val & 0x00400000)
        if m := re.search(r"([0-9A-Fa-f]{8,16})\s+EH Continuation RVA", line):
            result["ehcont_rva"] = m.group(1)
        if m := re.search(r"(\d+)\s+EH Continuation Count", line):
            result["ehcont_count"] = int(m.group(1))

        # if m := re.search(r"EH Continuation RVA\s+([0-9A-Fa-f]+)", line):
        #     result["ehcont_rva"] = m.group(1)
        # if m := re.search(r"EH Continuation Count\s+(\d+)", line):
        #     result["ehcont_count"] = int(m.group(1))

    return result


def parse_pool_used(
    output: str,
    tags: list[str] | None = None,
    top_n: int = 25,
) -> list[dict[str, Any]]:
    """Parse WinDbg `!poolused` output (Windows 11 4-column format).

    Format: Tag NPAllocs NPUsed PGAllocs PGUsed
    Optionally filters to `tags` and sorts descending by total bytes.
    """
    pat = re.compile(r"^\s*(\S{4})\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$")
    tag_filter = set(tags) if tags else None
    rows: list[dict[str, Any]] = []

    for line in output.splitlines():
        if m := pat.match(line):
            tag = m.group(1)
            if tag_filter is not None and tag not in tag_filter:
                continue
            np_allocs = int(m.group(2))
            np_bytes = int(m.group(3))
            pg_allocs = int(m.group(4))
            pg_bytes = int(m.group(5))
            rows.append(
                {
                    "tag": tag,
                    "non_paged_allocs": np_allocs,
                    "non_paged_bytes": np_bytes,
                    "paged_allocs": pg_allocs,
                    "paged_bytes": pg_bytes,
                    "total_bytes": np_bytes + pg_bytes,
                }
            )

    rows.sort(key=lambda r: r["total_bytes"], reverse=True)
    return rows[:top_n] if top_n > 0 else rows


def parse_module_base(output: str, module_name: str) -> int:
    """Extract module load base address from `lm vm <module>` output."""
    escaped = re.escape(module_name)
    pat = re.compile(
        rf"^([0-9A-Fa-f]{{16}})\s+[0-9A-Fa-f]{{16}}\s+{escaped}\b", re.IGNORECASE
    )
    for raw_line in output.splitlines():
        line = raw_line.replace("`", "").strip()
        if m := pat.match(line):
            return int(m.group(1), 16)
    return 0


def parse_array_occupancy(output: str, total_slots: int) -> dict[str, Any]:
    """Parse output from the generic `.for` occupancy probe."""
    lit_slots = 0
    total_items = -1
    max_depth = -1

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if m := re.match(r"^OCCUPANCY_RESULT\s+(-?\d+)\s+(-?\d+)\s+(-?\d+)$", line):
            lit_slots = int(m.group(1))
            total_items = int(m.group(2))
            max_depth = int(m.group(3))
            break

    load_factor_pct = (
        round((lit_slots * 100.0) / total_slots, 3)
        if total_slots > 0 and lit_slots >= 0
        else 0.0
    )
    return {
        "lit_slots": lit_slots,
        "total_slots": total_slots,
        "total_items": total_items if total_items >= 0 else None,
        "max_depth": max_depth if max_depth >= 0 else None,
        "load_factor_pct": load_factor_pct,
    }


def parse_pte_residence(output: str) -> dict[str, int]:
    """Count resident vs. non-resident 4 KB pages from a `.for { !pte }` walk."""
    total_pages = 0
    resident_pages = 0
    # va_pat = re.compile(r"^\s+VA\s+[0-9A-Fa-f]{16}")
    # valid_pat = re.compile(r"pfn\s+[0-9A-Fa-f]+\s+\S+V\s*$")
    va_pat = re.compile(r"^\s*VA\s+[0-9A-Fa-f]{16}")
    valid_pat = re.compile(r"pfn\s+[0-9A-Fa-f]+\s+\S+V\s*$")

    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        if va_pat.match(line):
            total_pages += 1
        elif valid_pat.search(line):
            resident_pages += 1

    return {
        "total_pages": total_pages,
        "resident_pages": resident_pages,
        "non_resident_pages": max(0, total_pages - resident_pages),
        "resident_bytes": resident_pages * 4096,
    }


def parse_symbol_list(output: str) -> list[dict[str, Any]]:
    """Parse `x <module>!*` output into deduplicated (address, name) entries."""
    symbols: list[dict[str, Any]] = []
    seen_addrs: set[int] = set()
    pat = re.compile(r"^([0-9A-Fa-f]{16})\s+\S+!(\S+)")

    for raw_line in output.splitlines():
        line = raw_line.strip().replace("`", "")
        if m := pat.match(line):
            addr = int(m.group(1), 16)
            if addr not in seen_addrs:
                seen_addrs.add(addr)
                symbols.append({"address": addr, "name": m.group(2)})

    return symbols


def measure_section_symbols(
    symbols: list[dict[str, Any]],
    section_start: int,
    section_end: int,
    top_n: int = 25,
) -> list[dict[str, Any]]:
    """Estimate symbol sizes inside [section_start, section_end) via address gaps."""
    in_section = sorted(
        (s for s in symbols if section_start <= int(s["address"]) < section_end),
        key=lambda s: int(s["address"]),
    )
    if not in_section:
        return []

    total_size = max(1, section_end - section_start)
    sized: list[dict[str, Any]] = []
    for i, sym in enumerate(in_section):
        addr = int(sym["address"])
        next_addr = (
            int(in_section[i + 1]["address"])
            if i + 1 < len(in_section)
            else section_end
        )
        size = next_addr - addr
        if size > 0:
            sized.append(
                {
                    "name": sym["name"],
                    "address": f"0x{addr:016x}",
                    "size_bytes": size,
                    "pct_of_section": round(size * 100.0 / total_size, 2),
                }
            )

    sized.sort(key=lambda s: s["size_bytes"], reverse=True)
    return sized[:top_n] if top_n > 0 else sized
