# rag-mcp-ops-blueprint

> **A practical LLM + MCP + RAG blueprint for packaging expert tribal knowledge into deterministic, low-token team capabilities.**

`rag-mcp-ops-blueprint` is a reproducible reference implementation that applies a **3-layer decoupled architecture** to **Windows crash-dump, memory-leak, and resident-footprint triage** across kernel drivers (`.sys`) and user-mode C/C++ services (`.exe`).

Instead of pasting thousands of lines of raw `!analyze -v` output into a chat window—or burying an entire investigation inside one rigid script—this blueprint separates **deterministic execution**, **institutional memory**, and **reasoning** into clean, reusable layers.

---

## Architecture: 3 Decoupled Layers

Think about how a seasoned engineer actually troubleshoots: they probe for signals, check their playbook based on what comes back, and coordinate the next step. To make that reusable across a team, the repo separates those responsibilities across three clear boundaries:

```text
[ Developer / Ticket ] (--dump, optional --binary, --pdb, --symptom)
         │
         ▼
┌────────────────────────────────────────────────────────────────────┐
│  1. The Coordinator (services/agent/app.py)                        │
│     • LangGraph / LangChain ReAct loop over stdio                  │
│     • OpenAI-compatible ChatOpenAI (Ollama / Qwen / vLLM / API)    │
│     • Reads compact JSON evidence & pivots organically             │
└─────────────────────────┬──────────────────────────────────────────┘
                          │ Tool Call (MCP)
                          ▼
┌────────────────────────────────────────────────────────────────────┐
│  2. Deterministic Probes (services/mcp_server/)                    │
│     • FastMCP server wrapping headless cdb.exe & dumpbin.exe       │
│     • Composable, mid-level, read-only primitives                  │
│     • Strips raw noise locally → returns compact JSON              │
│     • Linux/macOS CI fallback via captured .txt transcripts        │
└─────────────────────────┬──────────────────────────────────────────┘
                          │ Playbooks & Profiles
                          ▼
┌────────────────────────────────────────────────────────────────────┐
│  3. Playbooks & Profiles (data/runbooks/ & data/crash_cases/)      │
│     • Versioned Markdown playbooks (triage order & heuristics)     │
│     • Lightweight JSON profiles (pool tags, table descriptors)     │
│     • Structured past-crash case cards for correlation             │
└────────────────────────────────────────────────────────────────────┘
```

### 1. Deterministic Probes (`services/mcp_server/`) — *"The Eyes & Hands"*
* **Right-sized abstraction:** Composable, mid-level, read-only probes—not a raw shell where the LLM hallucinates WinDbg syntax, and not a monolithic `triage_crash()` black box that breaks when reality goes sideways.
* **Key primitives:**
  * `list_loaded_modules` — Confirms exact loaded module names, versions, and base addresses.
  * `inspect_pe_sections` — Compares static disk headers (`RawSize`) vs. loaded image headers (`VirtualSize`) to expose zero-initialized BSS gaps and hardening flags.
  * `measure_section_residency` — Walks `.data` page tables (PTEs) to measure **Actual** physical 4 KB pages backed by RAM vs. the linker **Ceiling**.
  * `rank_section_symbols` — Uses PDB address-gap sizing to rank the largest static/global contributors.
  * `get_pool_usage` — Parses `!poolused` output into sorted JSON rows (filtered by profile pool tags or ranked globally).
  * `probe_array_occupancy` — Scans struct arrays, pointer tables, or `LIST_ENTRY` hash buckets to separate **oversized static tables** and **hash collisions** from true memory leaks.
  * `analyze_dump_triage` / `inspect_memory_and_footprint` / `inspect_threads_and_locks` — High-signal triage, heap/pool, and lock/thread summaries.
* **Cross-platform CI fallback:** Passing a `.txt`, `.log`, or `.out` transcript fixture bypasses `cdb.exe`, allowing every parser and tool test to run cleanly on Linux/macOS CI runners.

### 2. Playbooks & Profiles (`data/runbooks/` & `data/crash_cases/`) — *"The Memory"*
* **Generic Playbooks (Markdown):** Short, versioned guides (`playbook_memory_leaks.md`, `playbook_driver_footprint.md`, `windbg_triage_playbook.md`) capturing reusable triage sequences, Mode 0 capture checklists, and reporting rules—pulled on demand only when a symptom matches.
* **Lightweight Profiles (JSON):** Plug-in data packs storing domain-specific constants (module prefixes, 4-character pool tags, table descriptors) strictly as data—zero hardcoded constants in server code.
* **Start simple, scale cleanly:** Uses a local file reader out of the box with zero extra infrastructure, behind MCP tool signatures designed to swap cleanly into a vector store (e.g., **Qdrant**) as historical postmortems grow.

### 3. The Agent (`services/agent/app.py`) — *"The Coordinator"*
* **Model-agnostic orchestration:** A CLI-driven **LangGraph / LangChain** ReAct agent connected to the MCP server over `stdio` via `MultiServerMCPClient`.
* **Zero-code endpoint switching:** Talks to any OpenAI-compatible `/v1` endpoint via `ChatOpenAI`—defaulting to local **Ollama / Qwen** (`qwen4:35b-a3b` or `qwen2.5:7b`) so sensitive dumps never leave your machine, and switching to **vLLM** or an enterprise gateway via environment variables alone.

---

## Repository Structure & Decoupled Target Boundary

All proprietary source code, `.pdb` symbols, `.dmp` files, and team-specific known issues stay **outside** this repository and attach at runtime via CLI flags or environment variables:

```text
rag-mcp-ops-blueprint/
├── config/                  # Target workspace contracts (optional)
├── data/
│   ├── runbooks/            # Versioned Markdown playbooks & JSON driver profiles
│   └── crash_cases/         # Structured past-crash / leak postmortem cards
├── services/
│   ├── agent/app.py         # LangGraph ReAct CLI agent (OpenAI-compatible)
│   └── mcp_server/
│       └── server.py        # FastMCP server wrapping cdb.exe / dumpbin.exe
├── tests/
│   └── fixtures/            # Pre-captured WinDbg .txt transcripts for Linux CI
├── pyproject.toml           # Python 3.12+ project metadata & dependencies
└── uv.lock                  # Cryptographically pinned dependency lockfile
```

---

## Quick Start

### Prerequisites
* **Python 3.12+** and **[`uv`](https://docs.astral.sh/uv/)**
* An OpenAI-compatible LLM endpoint (e.g., local [Ollama](https://ollama.com/) serving `qwen2.5:7b` or `qwen4:35b-a3b`, or a vLLM server)
* **Windows Debugging Tools (`cdb.exe`)** *(only required when analyzing live binary `.dmp` files; optional for `.txt` fixture testing on Linux/macOS)*

### 1. Clone & Install (Reproducible Environment)
```bash
git clone https://github.com/susruths/rag-mcp-ops-blueprint.git
cd rag-mcp-ops-blueprint
uv sync --frozen
```

### 2. Configure Environment
Create a `.env` file in the project root (never commit secrets or internal URLs):

```env
# LLM Endpoint (defaults to local Ollama)
LLM_BASE_URL=http://localhost:11434/v1
LLM_API_KEY=not-needed
LLM_MODEL=qwen2.5:7b

# Optional: Windows Debugging Tools & External Target Workspace
CDB_PATH=C:/Program Files (x86)/Windows Kits/10/Debuggers/x64/cdb.exe
TARGET_REPO_PATH=
TARGET_SYMBOL_PATH=
TARGET_DUMP_DIR=
```

*(To switch to a **vLLM** endpoint on port `8000`, override `LLM_BASE_URL=http://localhost:8000/v1` and `LLM_MODEL=<model-name>`—no code changes required.)*

### 3. Run the Agent

**Cross-platform smoke test (using a captured WinDbg transcript fixture):**
```bash
uv run python services/agent/app.py \
  --dump tests/fixtures/driver_pool_footprint.txt \
  --symptom "Analyze resident memory footprint and check for pool leaks"
```

**Windows live dump triage (with optional binary and PDB symbols):**
```powershell
uv run python services/agent/app.py `
  --dump path\to\capture.dmp `
  --binary path\to\driver.sys `
  --pdb path\to\driver.pdb `
  --symptom "Resident memory exceeds SLA budget or grows over a 24-hour soak test"
```

---

## Testing & CI

This repository treats diagnostic tooling as pinned, versioned software. Every push runs clean-machine verification on Linux CI:

```bash
uv run ruff check .
uv run pytest -v
```

---

## Demo Today vs. Production Blueprint

A reference repo should be small enough to clone and run in minutes, while making the path to production explicit:

| Concern | Lightweight Demo Setup | Production Blueprint Pattern |
| :--- | :--- | :--- |
| **Inference** | Local Ollama (`qwen4:35b-a3b` / `qwen2.5:7b`) | On-prem vLLM / air-gapped enclave (zero data egress) |
| **Knowledge Store** | Local file reader over `data/runbooks/` | Vector DB (e.g., Qdrant) with metadata filtering & ticket ingestion |
| **Access & Transport** | Local `stdio` subprocess | Authenticated HTTP/SSE behind an RBAC gateway |
| **Execution Safety** | Direct local `cdb.exe` / `dumpbin.exe` wrappers | Isolated Windows analysis workers with read-only command allowlists |
| **Reliability & CI** | Pure-Python parser tests on Linux CI | Golden-fixture agent eval suite, pinned lockfiles & audit logs |

---

## Extending to Your Own Domain

WinDbg is just the worked example. Because domain rules live in `data/` and mechanics live behind typed MCP tools:
1. **Swap the probes** — Replace `cdb.exe` / `dumpbin.exe` with `gdb` + `readelf`, pcap/Wireshark analyzers, or multi-GB streaming log slicers.
2. **Add your playbooks** — Drop your team's triage sequences into `data/runbooks/` as short Markdown files.
3. **Attach your profiles** — Keep component-specific identifiers, tags, and known failure cards in JSON/Markdown right next to your production repo (`<TARGET_REPO_PATH>/docs/triage/`).

---
> **Companion Write-Up:** Read the full architectural walkthrough and design rationale in [Don't Write Another Prompt — Build a Reusable, Deterministic Diagnostic Engine](https://www.linkedin.com/pulse/practical-blueprint-packaging-expert-engineering-team-sudhakaran-byegc)

## License

MIT.
