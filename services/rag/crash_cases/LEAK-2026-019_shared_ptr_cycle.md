---
case_id: LEAK-2026-019
bugcheck_or_exception: heap_leak
faulting_module: subscription_broker
faulting_symbol: ClientSession::`vftable'
pool_tag_or_vtable: ClientSession::`vftable'
signature_tags: [shared-ptr-cycle, user-heap-leak, enable_shared_from_this]
---
## Symptom
Committed private heap bytes climb steadily while `active_sessions` metric reports 0.

## Key WinDbg Evidence
- `!heap -stat -h 0` shows 20,000 busy blocks matching `ClientSession` control block and 20,000 matching `0x800`-byte buffers
- `dps` on leaked block surfaces `subscription_broker!ClientSession::`vftable'` with strong refcount >= 1

## Root Cause
`ClientSession::attach()` stored a lambda capturing `shared_from_this()` by value inside `on_event_`, creating a self-referential strong cycle.

## Resolution
Switched capture to `weak_from_this()` and cleared `on_event_ = nullptr` on `close_session()`.