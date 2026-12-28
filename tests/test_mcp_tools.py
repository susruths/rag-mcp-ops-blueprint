from services.mcp_server.server import (
    analyze_dump_triage,
    inspect_memory_and_footprint,
    query_windbg_runbooks,
    search_past_crashes,
)


def test_analyze_dump_triage_extracts_bugcheck_and_symbol():
    res = analyze_dump_triage("tests/fixtures/race_condition_dump.txt")
    assert res["faulting_module"] == "mynetdrv"
    assert res["faulting_symbol"] == "mynetdrv!FlowTableLookup+0x42"
    assert len(res["call_stack"]) == 2


def test_inspect_memory_and_footprint_finds_pool_tag():
    res = inspect_memory_and_footprint(
        "tests/fixtures/driver_pool_footprint.txt", mode="kernel_pool"
    )
    assert len(res["top_pool_allocations"]) == 2
    first = res["top_pool_allocations"][0]
    assert first["tag"] == "FlwT"
    assert first["allocs"] == 48210
    assert first["frees"] == 1205
    assert first["outstanding_diff"] == 47005


def test_query_windbg_runbooks_matches_pool_leak():
    hits = query_windbg_runbooks("NonPaged pool tag memory leak footprint")
    assert len(hits) >= 1
    assert "Pool" in hits[0]["pattern"]


def test_search_past_crashes_boosts_exact_metadata():
    hits = search_past_crashes(
        fault_code="0xD1", module="mynetdrv", symbol="FlowTableLookup"
    )
    assert len(hits) >= 1
    assert hits[0]["case_id"] == "CRASH-2026-041"


def test_search_past_crashes_finds_shared_ptr_cycle():
    hits = search_past_crashes(
        symbol="ClientSession::`vftable'", symptom="active_sessions 0 heap leak"
    )
    assert len(hits) >= 1
    assert hits[0]["case_id"] == "LEAK-2026-019"
