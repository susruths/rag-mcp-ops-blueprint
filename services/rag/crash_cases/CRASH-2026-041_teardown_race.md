---
case_id: CRASH-2026-041
bugcheck_or_exception: 0xD1
faulting_module: mynetdrv.sys
faulting_symbol: FlowTableLookup+0x42
pool_tag_or_vtable: FlwT
signature_tags: [use-after-free, teardown-race, null-deref]
---
## Symptom
Intermittent DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xD1) during rapid link reconnects under load.

## Key WinDbg Evidence
- `rdx` held freed-pool poison (`0xfeeefeee`)
- Peer thread inside `FlowTableCleanup` concurrently without rundown protection

## Root Cause
Lockless hot-path lookup raced against asynchronous teardown.

## Resolution
Added `ExAcquireRundownProtection` around flow-entry access and verified with Driver Verifier.