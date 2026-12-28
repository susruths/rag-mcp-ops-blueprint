# WinDbg Triage, Memory Leak & Driver Footprint Playbook

## Pattern 1: Kernel Pool Memory Leak or Bloated Driver Footprint
- **WinDbg Signals:** `!poolused 2` shows non-paged (`Nonp`) or paged (`Paged`) allocation growth under a specific 4-character pool tag; `!poolfind <Tag>` reveals thousands of uniform-size allocations.
- **Root Cause:** Unfreed per-flow/per-request context structures on error/teardown paths, or oversized hash-table buckets / uncompacted node layouts inflating resident memory.
- **Remediation:**
  1. Audit allocation and free paths for the top leaking pool tag, especially early-return and error-handling branches.
  2. Compact per-flow structures and bucket layouts if steady-state footprint is high without leaks.
  3. If the source caller isn't obvious from static inspection, enable Driver Verifier Pool Tracking on a repro machine and inspect allocation headers with `dc <addr>-10`.

## Pattern 2: User-Mode Process Heap Leak (`!heap -s` / `!heap -stat`)
- **WinDbg Signals:** `!heap -s` shows high committed bytes in a single heap handle; `!heap -stat -h <heap>` highlights one dominant allocation size accounting for most busy blocks.
- **Root Cause:** Missing `Release()` / `free()` on COM interfaces or async callback contexts, or unbounded container growth.
- **Remediation:**
  1. Run `!heap -flt s <size>` to list addresses of the leaking block size.
  2. Inspect payload contents with `dps <addr>` to identify vtable pointers (`module!ClassName::`vftable'`) and trace the owning C++ class.

## Pattern 3: Race Condition / Use-After-Free (`0xC0000005` / `0xD1` / `!locks`)
- **WinDbg Signals:** `DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xD1)` or `EXCEPTION_ACCESS_VIOLATION (0xC0000005)` with freed-pool poison (`0xdeadbeef` / `0xfeeefeee`) in registers, or `!locks` / `~*k` showing concurrent teardown vs. lookup threads without synchronization.
- **Root Cause:** Lockless hot-path lookup racing against asynchronous teardown/deletion without reference counting or rundown protection (`ExAcquireRundownProtection`).
- **Remediation:**
  1. Inspect faulting thread (`kv`) alongside peer threads (`~*k` or `!stacks 2`) to spot concurrent cleanup routines.
  2. Enforce atomic reference counting or rundown protection before freeing shared flow/session objects.

## Pattern 4: Smart-Pointer Reference Cycle (`std::shared_ptr` / `std::enable_shared_from_this`)
- **WinDbg Signals:** `!heap -s` shows steady growth in committed bytes despite application logs reporting `active_count == 0`. `!heap -stat -h <heap>` highlights two matching busy block counts: one matching `_Ref_count_obj2<T>` / object size and one matching an internal buffer (`std::vector`). `dps <addr>` shows `module!ClassName::`vftable'` with strong refcount >= 1.
- **Root Cause:** A lambda or callback stored inside the object (or a long-lived dispatcher) captures `shared_from_this()` by value, preventing the strong reference count from reaching 0 on container erase.
- **Remediation:**
  1. Replace value captures of `shared_from_this()` with `weak_from_this()` (`if (auto self = weak.lock())`).
  2. Explicitly reset stored callback handlers during teardown (`on_event_ = nullptr;`).

## Workflow A: Crash Dump Triage (Kernel & User Mode)
Use when analyzing a bugcheck (BSOD), access violation, hang, deadlock, or unexpected process/driver crash from a `.dmp` file.

1. **Gather initial crash evidence:** Call `analyze_dump_triage` and `list_loaded_modules(dump_path, name_filter=..., pdb_path=...)`. Always pass `pdb_path` when supplied.
2. **Check binary hardening (if `--binary` provided):** Call `inspect_pe_load_config(sys_path)` (security cookie, SEH, CFG, `/guard:ehcont`, XFG) and `inspect_pe_sections(...)` if image corruption or layout mismatch is suspected.
3. **Classify the failure pattern:**
   - **Kernel bugchecks:** `0x9F` (blocked IRP during power transition), `0xD1` (invalid/pageable memory at `DISPATCH_LEVEL`+), `0x3B` (system service exception), `0x139` (list corruption / stack cookie / guard failure).
   - **User-mode exceptions:** `0xC0000005` (null deref / UAF / overrun), `0xC0000374` (double-free / heap metadata corruption).
4. **Investigate concurrency & deep context:** Call `inspect_threads_and_locks` for hangs/races/0x9F, and `run_cdb_probe` with focused read-only commands (`.ecxr; kn`, `dt <type> <addr>`, `dc <addr> L10`, `ln <addr>`).
5. **Correlate with historical cases:** Call `search_past_crashes` with the fault code, faulting module, and key stack symbols.

## Workflow B: Kernel Driver Resident Memory Footprint
Use when analyzing the steady-state memory footprint of a Windows kernel driver.

1. **Identify the module:** `list_loaded_modules(dump_path, name_filter=...)`.
2. **Static vs. loaded PE sections:** `inspect_pe_sections(sys_path=..., dump_path=..., module_name=...)` to note `Resident` vs. `Pageable` vs. `Discarded` (`INIT`) and any `.data` BSS gap (`virtual_size - raw_size`).
3. **Measure physical backing:** `measure_section_residency(dump_path, module_name, section_name=".data")` to compare PTE-backed RAM against the linker's virtual ceiling.
4. **Rank largest static globals:** If `.pdb` is available, call `rank_section_symbols(dump_path, module_name, section_name=".data")`.
5. **Inspect dynamic pool allocations:** `get_pool_usage(dump_path, tags=<profile_tags>)` if a driver profile exists in RAG; otherwise omit `tags` for top overall tags.
6. **Probe table occupancy (optional):** If the driver profile provides `table_descriptors`, call `probe_array_occupancy` to distinguish oversized static tables (low `load_factor_pct`) from hash collisions (high `max_depth`).
7. **Report in plain English:** 2–3 line verdict, then **Floor / Actual (PTE) / Ceiling**, top pool tags, top `.data` symbols, and next steps.

## Workflow C: Memory Leak & Pool/Heap Bloat Investigation
Use when investigating steady memory growth, non-paged/paged pool bloat, or suspected leaks in a kernel driver (`.sys`) or user-mode app (`.exe` / COM service).

1. **Orient & scope:** `list_loaded_modules` and check RAG for a matching driver profile (e.g., `profile_ics_rfe.json`).
2. **Separate static footprint from dynamic growth:** `inspect_pe_sections`, `measure_section_residency` (kernel `.data`), and `rank_section_symbols` (if `pdb_path` available).
3. **Probe dynamic allocations:**
   - *Kernel-mode:* `get_pool_usage` (prioritize **Non-Paged Pool**; compare deltas if T0 and T24 dumps exist).
   - *User-mode:* `inspect_memory_and_footprint` (or `run_cdb_probe` with `!address -summary` and `!heap -s`).
4. **Check table occupancy:** Use `probe_array_occupancy` if profile defines `table_descriptors`. High `total_items` with steady growth = likely leak; low `load_factor_pct` with high `max_depth` = hash collision bottleneck; low `load_factor_pct` with large `.data` = oversized static table.
5. **Targeted follow-up:** `run_cdb_probe` for read-only inspection (`dt`, `!pool`, `!handle 0 3`). Note skipped symbol-dependent probes if `pdb_path` is omitted.

## Missing Artifacts Checklist (No `.dmp` Provided)
If no `.dmp` file is attached, **do not run WinDbg probes or guess a root cause**. Return this checklist:
- **Required:** `.dmp` file (Complete/Active for kernel; two snapshots `soak_t0.dmp` and `soak_t24.dmp` for 24-hour growth; `-ma` full dump for user-mode).
- **Optional (Recommended):** `.sys`/`.exe` binary (PE/BSS/load-config checks) and matching `.pdb` symbols (`.data` global ranking and table occupancy).
- **Capture commands:**
  - User-mode snapshot: `procdump -ma <process_name_or_PID> C:\dumps\soak_t0.dmp`
  - User-mode crash: `procdump -e -ma <process_name_or_PID> C:\dumps\`
  - Heap stack traces: `gflags /i <app.exe> +ust`
  - Live kernel dump: `livekd -o C:\dumps\soak_t0.dmp` (enable Active/Complete Dump in `sysdm.cpl` → *Advanced* → *Startup and Recovery* → *Settings*; use Driver Verifier Pool Tracking on a repro machine for 24-hour pool leaks)
  - Re-run: `uv run python services/agent/app.py --dump C:\dumps\soak_t0.dmp --binary <path.sys/.exe> --pdb <path.pdb> --symptom "<jira summary>"`

## Reporting Format (Non-Expert Friendly)
1. **Verdict (2–3 lines):** Plain-English summary stating whether evidence points to a *dynamic leak*, *oversized static footprint*, *normal cache growth*, *crash mechanism*, or *inconclusive single snapshot*.
2. **Key Evidence Table:** Bugcheck/exception code, faulting module + version, or top pool tags / `.data` symbols / heap segments with exact bytes/MB and percentages.
3. **Plain-English Root Cause:** Clarify static BSS vs. dynamic pool/heap, Non-Paged vs. Paged impact, or crash mechanism without unnecessary WinDbg jargon.
4. **Remediation & Next Steps:** Concrete code/config fixes and only *new* live-capture actions (e.g., two dumps 10 minutes apart, PoolMon / Driver Verifier, PageHeap `gflags /p /enable <app.exe> /full`, or `gflags /i <app.exe> +ust`). Do not repeat commands already executed.