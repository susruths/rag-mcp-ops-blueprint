"""Unit tests for deterministic dumpbin/cdb parsers (runs on Linux & Windows)."""

from services.mcp_server.parsers import (
    measure_section_symbols,
    parse_load_config,
    parse_module_base,
    parse_pool_used,
    parse_pte_residence,
    parse_sections,
    parse_symbol_list,
    summarize_sections,
)

SAMPLE_SECTIONS = """
SECTION HEADER #1
   .text name
   12000 virtual size
    1000 virtual address (FFFFF80000001000 to FFFFF80000012FFF)
   12000 size of raw data
68000020 flags

SECTION HEADER #2
   .data name
  200000 virtual size
   20000 virtual address (FFFFF80000020000 to FFFFF8000021FFFF)
   10000 size of raw data
C8000040 flags

SECTION HEADER #3
    PAGE name
    8000 virtual size
  220000 virtual address
    8000 size of raw data
60000020 flags

SECTION HEADER #4
    INIT name
    4000 virtual size
  228000 virtual address
    4000 size of raw data
62000020 flags
"""

SAMPLE_LOAD_CONFIG = """
    FFFFF80000021234 Security Cookie
                   2 SEH Handler Count
            00400500 Guard Flags
    0000000000012340 EH Continuation RVA
                  42 EH Continuation Count
"""

SAMPLE_POOLUSED = """
 Sorting by Tag
 Pool Used:
 Tag    Allocs     Used    Allocs     Used
 RfeC       120    49152         0        0
 BwcM         4   131072         2     8192
 PBuf        50    20480         0        0
"""

SAMPLE_PTE = """
VA fffff80000020000
PXE at FFFF...    PPE at FFFF...    PDE at FFFF...    PTE at FFFF...
pfn 8d00b ---DA--KWEV pfn 8628b4 ---DA--KWEV pfn 808477 ---DA--KWEV pfn 752a35 ---DA--KWEV

VA fffff80000021000
PXE at FFFF...    PPE at FFFF...    PDE at FFFF...    PTE at FFFF...
pfn 8d00b ---DA--KWEV pfn 8628b4 ---DA--KWEV pfn 808477 ---DA--KWEV pfn 0 ----------
"""

SAMPLE_SYMBOLS = """
fffff800`00020000 mydriver!g_TableA = <no type info>
fffff800`00020000 mydriver!g_TableA = <no type info>
fffff800`00024000 mydriver!g_TableB = <no type info>
fffff800`00030000 mydriver!g_Other = <no type info>
"""


def test_parse_and_summarize_sections():
    sections = parse_sections(SAMPLE_SECTIONS)
    assert len(sections) == 4
    data_sec = next(s for s in sections if s["name"] == ".data")
    assert data_sec["bss_size"] == 0x1F0000
    assert data_sec["type"] == "Data"
    assert data_sec["residence"] == "Resident"

    totals = summarize_sections(sections)
    assert totals["resident_code"] == 0x12000
    assert totals["pageable_code"] == 0x8000
    assert totals["discarded_code"] == 0x4000
    assert totals["resident_data"] == 0x200000
    assert totals["resident_data_bss"] == 0x1F0000


def test_parse_load_config():
    lc = parse_load_config(SAMPLE_LOAD_CONFIG)
    assert lc["has_security_cookie"] is True
    assert lc["seh_handler_count"] == 2
    assert lc["guard_flags_hex"] == "00400500"
    assert lc["has_ehcont"] is True
    assert lc["ehcont_count"] == 42
    assert "CF instrumented" in lc["guard_flag_names"]


def test_parse_pool_used():
    rows = parse_pool_used(SAMPLE_POOLUSED)
    assert rows[0]["tag"] == "BwcM"
    assert rows[0]["total_bytes"] == 139264
    filtered = parse_pool_used(SAMPLE_POOLUSED, tags=["RfeC"])
    assert len(filtered) == 1
    assert filtered[0]["non_paged_bytes"] == 49152


def test_parse_module_base():
    lm = "fffff806`b1500000 fffff806`b1750000   mydriver   (deferred)"
    assert parse_module_base(lm, "mydriver") == 0xFFFFF806B1500000
    assert parse_module_base(lm, "missing") == 0


def test_parse_pte_residence():
    res = parse_pte_residence(SAMPLE_PTE)
    assert res["total_pages"] == 2
    assert res["resident_pages"] == 1
    assert res["non_resident_pages"] == 1
    assert res["resident_bytes"] == 4096


def test_parse_and_measure_section_symbols():
    syms = parse_symbol_list(SAMPLE_SYMBOLS)
    assert len(syms) == 3  # deduplicated
    ranked = measure_section_symbols(syms, 0xFFFFF80000020000, 0xFFFFF80000040000)
    assert ranked[0]["name"] == "g_Other"
    assert ranked[0]["size_bytes"] == 0x10000
    assert ranked[1]["name"] == "g_TableB"
    assert ranked[1]["size_bytes"] == 0xC000
