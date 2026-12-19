import os
import re
import shutil
import subprocess
from pathlib import Path
from mcp.server.fastmcp import FastMCP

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