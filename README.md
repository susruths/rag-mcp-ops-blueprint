# rag-mcp-ops-blueprint

[![Clean-Machine CI](https://github.com/<your-username>/rag-mcp-ops-blueprint/actions/workflows/ci.yml/badge.svg)](https://github.com/<your-username>/rag-mcp-ops-blueprint/actions/workflows/ci.yml)

A reproducible, decoupled **Model Context Protocol (MCP) + Agentic RAG** blueprint for deterministic **WinDbg crash-dump, memory-leak, and resident-footprint triage** across Windows kernel drivers and user-mode C/C++ services.

> **Design Principle:** *Keep the LLM out of the raw extraction path.*  
> Deterministic Python tools and headless **`cdb.exe`** collect exact pool tags, heap statistics, vtables, and thread stacks first. The LLM acts purely as the reasoning coordinator—querying your team's triage playbooks via RAG only after gathering hard evidence.

---

## Architecture

```text
User Query (Crash / Leak / Footprint Symptom)
       │
       ▼
┌──────────────────────────────┐
│   LangGraph ReAct Agent      │◄─── OpenAI-Compatible Endpoint
│     (services/agent/)        │     (vLLM / Ollama Qwen / Enterprise Foundry)
└──────────────┬───────────────┘
               │  MCP (stdio)
               ▼
┌──────────────────────────────────────────────────────────┐
│             MCP Server (services/mcp_server/)            │
│                                                          │
│  • analyze_dump_triage()          ──► cdb.exe (!analyze) │
│  • inspect_memory_and_footprint() ──► !poolused / !heap  │
│  • inspect_threads_and_locks()    ──► !locks / ~*k       │
│  • query_windbg_runbooks()        ──► RAG Playbooks      │
└──────────────────────────┬───────────────────────────────┘
                           │
                           ▼
        External Target Production Repo (Optional / IP-Safe)
        [Source Code | .pdb Symbols | .dmp Dumps | docs/triage/]
