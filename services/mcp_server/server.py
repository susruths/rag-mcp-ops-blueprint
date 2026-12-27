from __future__ import annotations
import os
import re
import shutil
import subprocess
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from typing import Any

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
from services.mcp_server.runners import run_cdb, run_dumpbin




mcp = FastMCP("rag-mcp-ops-blueprint")

TARGET_REPO_PATH = os.getenv("TARGET_REPO_PATH", "")
TARGET_SYMBOL_PATH = os.getenv("TARGET_SYMBOL_PATH", "")
TARGET_DUMP_DIR = os.getenv("TARGET_DUMP_DIR", "")

RUNBOOK_DIRS = [Path("data/runbooks")]
CRASH_CASE_DIRS = [Path("data/crash_cases")]

if TARGET_REPO_PATH:
    repo_triage = Path(TARGET_REPO_PATH) / "docs" / "triage"
    RUNBOOK_DIRS.append(repo_triage)
    CRASH_CASE_DIRS.append(repo_triage / "past_crashes")



@mcp.tool()
def probe_array_occupancy(
    dump_path: str,
    module_name: str,
    symbol: str,
    mode: str,
    count: int,
    stride: int,
    value_offset: int = 0,
    pdb_path: str | None = None,
) -> dict[str, Any]:
    """Measure occupancy/load factor for a kernel array or hash table.

    mode:
      - "counter_u32": reads DWORD at (symbol + i*stride + value_offset); tracks lit, sum, max.
      - "ptr_nonnull": counts non-null pointers at (symbol + i*stride).
      - "list_entry_head": counts LIST_ENTRY buckets where Flink != &bucket[i].
    """
    if count <= 0 or stride <= 0:
        return {"error": "count and stride must be positive integers."}

    sym_expr = f"{module_name}!{symbol}"
    init_cmd = "r $t1 = 0; r $t2 = 0; r $t3 = 0;"

    if mode == "counter_u32":
        loop_cmd = (
            f".for (r $t0 = 0; @$t0 < {count}; r $t0 = @$t0 + 1) {{ "
            f"r $t13 = dwo({sym_expr} + @$t0 * {stride} + {value_offset}); "
            f".if (@$t13 > 0) {{ r $t1 = @$t1 + 1; r $t2 = @$t2 + @$t13; "
            f".if (@$t13 > @$t3) {{ r $t3 = @$t13 }} }} }}"
        )
        print_cmd = '.printf "OCCUPANCY_RESULT %I64d %I64d %I64d\\n", @$t1, @$t2, @$t3'
    elif mode == "ptr_nonnull":
        loop_cmd = (
            f".for (r $t0 = 0; @$t0 < {count}; r $t0 = @$t0 + 1) {{ "
            f"r $t13 = poi({sym_expr} + @$t0 * {stride}); "
            f".if (@$t13 != 0) {{ r $t1 = @$t1 + 1 }} }}"
        )
        print_cmd = '.printf "OCCUPANCY_RESULT %I64d -1 -1\\n", @$t1'
    elif mode == "list_entry_head":
        loop_cmd = (
            f".for (r $t0 = 0; @$t0 < {count}; r $t0 = @$t0 + 1) {{ "
            f"r $t13 = poi({sym_expr} + @$t0 * {stride}); "
            f"r $t19 = {sym_expr} + @$t0 * {stride}; "
            f".if (@$t13 != @ $t19) {{ r $t1 = @$t1 + 1 }} }}"
        )
        print_cmd = '.printf "OCCUPANCY_RESULT %I64d -1 -1\\n", @$t1'
    else:
        return {
            "error": f"Unknown mode '{mode}'. Use 'counter_u32', 'ptr_nonnull', or 'list_entry_head'."
        }

    raw = run_cdb(
        dump_path,
        [".reload", init_cmd, loop_cmd, print_cmd],
        pdb_path=pdb_path,
        timeout_sec=180,
    )
    stats = parse_array_occupancy(raw, total_slots=count)
    return {
        "module_name": module_name,
        "symbol": symbol,
        "mode": mode,
        **stats,
    }


@mcp.tool()
def list_loaded_modules(
    dump_path: str,
    name_filter: str | None = None,
    pdb_path: str | None = None,
) -> dict[str, Any]:
    """List loaded modules in a crash/memory dump, optionally filtered by substring."""
    out = run_cdb(dump_path, [".reload", "lm"], pdb_path=pdb_path, timeout_sec=60)
    lines = [
        ln.strip()
        for ln in out.splitlines()
        if ln.strip() and (not name_filter or name_filter.lower() in ln.lower())
    ]
    return {"dump_path": dump_path, "count": len(lines), "modules": lines[:100]}


@mcp.tool()
def inspect_pe_sections(
    sys_path: str | None = None,
    dump_path: str | None = None,
    module_name: str | None = None,
    pdb_path: str | None = None,
) -> dict[str, Any]:
    """Inspect PE sections from a .sys file (dumpbin /headers) and/or loaded dump (!dh)."""
    if not sys_path and not (dump_path and module_name):
        return {
            "error": "Provide sys_path, or provide both dump_path and module_name."
        }

    result: dict[str, Any] = {}
    if sys_path:
        raw = run_dumpbin(sys_path, "/headers")
        sections = parse_sections(raw)
        result["disk_sections"] = sections
        result["disk_totals"] = summarize_sections(sections)

    if dump_path and module_name:
        raw = run_cdb(
            dump_path,
            [".reload", f"!dh {module_name}"],
            pdb_path=pdb_path,
            timeout_sec=60,
        )
        sections = parse_sections(raw)
        result["loaded_sections"] = sections
        result["loaded_totals"] = summarize_sections(sections)

    return result


@mcp.tool()
def inspect_pe_load_config(sys_path: str) -> dict[str, Any]:
    """Inspect PE load config (security cookie, SEH count, CFG/EHCONT guard flags)."""
    raw = run_dumpbin(sys_path, "/loadconfig")
    return {"sys_path": sys_path, "load_config": parse_load_config(raw)}


@mcp.tool()
def get_pool_usage(
    dump_path: str,
    tags: list[str] | None = None,
    top_n: int = 25,
    pdb_path: str | None = None,
) -> dict[str, Any]:
    """Query !poolused from a kernel dump, optionally filtering to specific 4-char tags."""
    raw = run_cdb(dump_path, ["!poolused"], pdb_path=pdb_path, timeout_sec=90)
    rows = parse_pool_used(raw, tags=tags, top_n=top_n)
    return {"dump_path": dump_path, "count": len(rows), "tags": rows}


@mcp.tool()
def measure_section_residency(
    dump_path: str,
    module_name: str,
    section_name: str = ".data",
    max_pages: int = 4096,
    pdb_path: str | None = None,
) -> dict[str, Any]:
    """Walk PTEs for a module section (e.g. .data) to count physically resident 4 KB pages."""
    meta_out = run_cdb(
        dump_path,
        [".reload", f"lm vm {module_name}", f"!dh {module_name}"],
        pdb_path=pdb_path,
        timeout_sec=60,
    )
    base = parse_module_base(meta_out, module_name)
    sections = parse_sections(meta_out)
    target = next((s for s in sections if s["name"] == section_name), None)
    if not base or not target:
        return {
            "error": f"Could not resolve base address or section '{section_name}' for '{module_name}'."
        }

    start = base + int(target["virtual_address"])
    total_bytes = min(int(target["virtual_size"]), max_pages * 0x1000)
    end = start + total_bytes
    pte_cmd = (
        f".for (r $t0 = 0x{start:X}; @$t0 < 0x{end:X}; r $t0 = @$t0 + 0x1000) "
        "{ !pte @$t0; }"
    )
    pte_out = run_cdb(dump_path, [".reload", pte_cmd], pdb_path=pdb_path, timeout_sec=180)
    residency = parse_pte_residence(pte_out)
    return {
        "module_name": module_name,
        "section_name": section_name,
        "base_address": f"0x{base:016x}",
        "section_start": f"0x{start:016x}",
        "scanned_bytes": total_bytes,
        **residency,
    }


@mcp.tool()
def rank_section_symbols(
    dump_path: str,
    module_name: str,
    section_name: str = ".data",
    top_n: int = 25,
    pdb_path: str | None = None,
) -> dict[str, Any]:
    """Rank largest static/global symbols in a module section via address-gap sizing."""
    meta_out = run_cdb(
        dump_path,
        [".reload", f"lm vm {module_name}", f"!dh {module_name}"],
        pdb_path=pdb_path,
        timeout_sec=60,
    )
    base = parse_module_base(meta_out, module_name)
    sections = parse_sections(meta_out)
    target = next((s for s in sections if s["name"] == section_name), None)
    if not base or not target:
        return {
            "error": f"Could not resolve base address or section '{section_name}' for '{module_name}'."
        }

    start = base + int(target["virtual_address"])
    end = start + int(target["virtual_size"])
    sym_out = run_cdb(
        dump_path,
        [".reload", f"x {module_name}!*"],
        pdb_path=pdb_path,
        timeout_sec=120,
    )
    symbols = parse_symbol_list(sym_out)
    ranked = measure_section_symbols(symbols, start, end, top_n=top_n)
    return {
        "module_name": module_name,
        "section_name": section_name,
        "total_symbols_seen": len(symbols),
        "contributors": ranked,
    }


@mcp.tool()
def run_cdb_probe(
    dump_path: str,
    command: str,
    max_lines: int = 150,
    pdb_path: str | None = None,
) -> dict[str, Any]:
    """Run a targeted read-only cdb.exe command when mid-level probes need follow-up."""
    raw = run_cdb(dump_path, [".reload", command], pdb_path=pdb_path, timeout_sec=90)
    lines = raw.splitlines()
    truncated = len(lines) > max_lines
    return {
        "command": command,
        "truncated": truncated,
        "total_lines": len(lines),
        "output": "\n".join(lines[:max_lines]),
    }



def _run_cdb(target_path: str, debugger_commands: str) -> str:
    import sys
    print(f"[DEBUG _run_cdb] target={target_path} cmds={debugger_commands}", file=sys.stderr, flush=True)
    path = Path(target_path)
    if not path.is_absolute() and TARGET_DUMP_DIR:
        path = Path(TARGET_DUMP_DIR) / path

    if not path.exists():
        return f"ERROR: Target file not found: {path}"

    # Support captured WinDbg output fixtures for cross-platform CI & demos
    if path.suffix.lower() in {".txt", ".log", ".out"}:
        return path.read_text(encoding="utf-8", errors="replace")

    cdb_bin = os.getenv("CDB_PATH") or shutil.which("cdb.exe") or shutil.which("cdb")
    if not cdb_bin:
        return (
            "ERROR: cdb.exe not found on PATH. Install Windows Debugging Tools or set CDB_PATH "
            "(or pass a captured WinDbg output .txt fixture for offline/Linux CI testing)."
        )

    cmd = [cdb_bin, "-z", str(path)]
    if TARGET_SYMBOL_PATH:
        cmd += ["-y", TARGET_SYMBOL_PATH]
    if TARGET_REPO_PATH:
        cmd += ["-srcpath", TARGET_REPO_PATH]
    cmd += ["-c", f"{debugger_commands}; q"]

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return proc.stdout


def _parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Parse minimal YAML-like frontmatter (--- ... ---) from a Markdown crash card."""
    if not text.startswith("---"):
        return {}, text
    parts = text.split("---", 2)
    if len(parts) < 3:
        return {}, text

    meta: dict[str, str] = {}
    for line in parts[1].splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip().lower()] = v.strip()
    return meta, parts[2].strip()


@mcp.tool()
def analyze_dump_triage(target_path: str) -> dict:
    """
    Run initial WinDbg triage (!analyze -v, vertarget) on a kernel or user-mode crash dump
    to extract bugcheck/exception codes, faulting module, and call stack.
    """
    raw = _run_cdb(target_path, "vertarget; !analyze -v")
    if raw.startswith("ERROR:"):
        return {"error": raw}

    bugcheck = re.findall(r"(BugCheck\s+[0-9a-fA-Fx]+|ExceptionCode:\s*[0-9a-fA-Fx]+)", raw)
    faulting_mod = re.findall(r"MODULE_NAME:\s*(\S+)", raw)
    faulting_sym = re.findall(r"SYMBOL_NAME:\s*(\S+)", raw)
    stack_lines = [
        line.strip()
        for line in raw.splitlines()
        if re.match(r"^[0-9a-fA-F`]+\s+[0-9a-fA-F`]+\s+\S+!\S+", line.strip())
    ]

    return {
        "target": target_path,
        "fault_codes": sorted(set(bugcheck)),
        "faulting_module": faulting_mod[0] if faulting_mod else "unknown",
        "faulting_symbol": faulting_sym[0] if faulting_sym else "unknown",
        "call_stack": stack_lines[:12],
        "raw_excerpt": raw[:2500],
    }


@mcp.tool()
def inspect_memory_and_footprint(
    target_path: str, mode: str = "kernel_pool", tag_or_heap: str = ""
) -> dict:
    """
    Analyze driver resident memory footprint or leak sources using WinDbg pool/heap commands.
    - mode='kernel_pool': runs !poolused 2 (and !poolfind <tag> if tag_or_heap is provided)
    - mode='user_heap': runs !heap -s (and !heap -stat -h <heap> if tag_or_heap is provided)
    """
    if mode == "user_heap":
        cmds = f"!heap -s; !heap -stat -h {tag_or_heap}" if tag_or_heap else "!heap -s"
    else:
        cmds = f"!poolused 2; !poolfind {tag_or_heap}" if tag_or_heap else "!poolused 2"

    raw = _run_cdb(target_path, cmds)
    if raw.startswith("ERROR:"):
        return {"error": raw}
    pool_entries = []
    for line in raw.splitlines():
        m = re.match(
            r"^([A-Za-z0-9_]{4})\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)",
            line.strip(),
        )
        if m:
            tag, allocs, frees, diff, total_bytes, per_alloc = m.groups()
            pool_entries.append(
                {
                    "tag": tag,
                    "allocs": int(allocs),
                    "frees": int(frees),
                    "outstanding_diff": int(diff),
                    "bytes": int(total_bytes),
                    "bytes_per_alloc": int(per_alloc),
                }
            )
    return {
        "mode": mode,
        "filter": tag_or_heap or "none",
        "top_pool_allocations": pool_entries[:10],
        "raw_excerpt": raw[:2500],
    }

    # pool_lines = [
    #     line.strip()
    #     for line in raw.splitlines()
    #     if re.match(r"^[A-Za-z0-9_]{4}\s+\d+\s+", line.strip())
    # ]
    # vtable_hits = re.findall(r"\S+!\S+::`vftable'", raw)

    # return {
    #     "mode": mode,
    #     "filter": tag_or_heap or "none",
    #     "top_pool_allocations": pool_lines[:10],
    #     "detected_cpp_vtables": sorted(set(vtable_hits))[:10],
    #     "raw_excerpt": raw[:2500],
    # }


@mcp.tool()
def inspect_threads_and_locks(target_path: str, is_kernel: bool = True) -> dict:
    """
    Inspect thread stacks and lock contention to diagnose race conditions or deadlocks.
    Runs '!locks; !stacks 2' for kernel dumps or '~*k' for user-mode process dumps.
    """
    cmds = "!locks; !stacks 2" if is_kernel else "~*k"
    raw = _run_cdb(target_path, cmds)
    if raw.startswith("ERROR:"):
        return {"error": raw}

    thread_headers = [
        line.strip()
        for line in raw.splitlines()
        if re.match(r"^(\.?\s*\d+\s+Id:|THREAD\s+[0-9a-fA-F]+)", line.strip())
    ]
    return {
        "scope": "kernel" if is_kernel else "user_process",
        "thread_count_detected": len(thread_headers),
        "threads_summary": thread_headers[:15],
        "raw_excerpt": raw[:2500],
    }


@mcp.tool()
def query_windbg_runbooks(query: str) -> list[dict]:
    """Search WinDbg triage runbooks for general bugcheck, pool/heap leak, or race-condition patterns."""
    terms = [t.lower() for t in re.findall(r"\w+", query) if len(t) > 2]
    results = []

    for rdir in RUNBOOK_DIRS:
        if not rdir.exists():
            continue
        for md_file in rdir.glob("*.md"):
            content = md_file.read_text(encoding="utf-8")
            for sec in content.split("\n## "):
                score = sum(1 for term in terms if term in sec.lower())
                if score > 0:
                    title = sec.splitlines()[0].lstrip("# ").strip()
                    results.append(
                        {
                            "source": md_file.name,
                            "pattern": title,
                            "relevance_score": score,
                            "guidance": sec.strip(),
                        }
                    )

    results.sort(key=lambda x: x["relevance_score"], reverse=True)
    return results[:3] if results else [{"message": "No matching WinDbg playbook pattern found."}]


@mcp.tool()
def search_past_crashes(
    fault_code: str = "",
    module: str = "",
    symbol: str = "",
    symptom: str = "",
) -> list[dict]:
    """
    Search structured past crash/leak post-mortem cards using hybrid scoring:
    exact metadata matches (fault_code, module, symbol/vtable) get boosted above keyword matches.
    """
    symptom_terms = [t.lower() for t in re.findall(r"\w+", symptom) if len(t) > 2]
    matches = []

    for cdir in CRASH_CASE_DIRS:
        if not cdir.exists():
            continue
        for md_file in cdir.glob("*.md"):
            raw = md_file.read_text(encoding="utf-8")
            meta, body = _parse_frontmatter(raw)
            score = 0

            # Exact metadata boosts
            if fault_code and fault_code.lower() in meta.get("bugcheck_or_exception", "").lower():
                score += 5
            if module and module.lower() in meta.get("faulting_module", "").lower():
                score += 4
            if symbol and (
                symbol.lower() in meta.get("faulting_symbol", "").lower()
                or symbol.lower() in meta.get("pool_tag_or_vtable", "").lower()
            ):
                score += 6

            # Keyword fallback over symptom + tags + body
            haystack = f"{' '.join(meta.values())} {body}".lower()
            score += sum(1 for term in symptom_terms if term in haystack)

            if score > 0:
                matches.append(
                    {
                        "case_id": meta.get("case_id", md_file.stem),
                        "source": md_file.name,
                        "relevance_score": score,
                        "metadata": meta,
                        "details": body[:1500],
                    }
                )

    matches.sort(key=lambda x: x["relevance_score"], reverse=True)
    return matches[:3] if matches else [{"message": "No matching past crash case found."}]


if __name__ == "__main__":
    mcp.run(transport="stdio")