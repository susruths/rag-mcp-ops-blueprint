import argparse
import asyncio
import os

from dotenv import load_dotenv

# from langgraph.prebuilt import create_react_agent
from langchain.agents import create_agent
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_openai import ChatOpenAI

load_dotenv()


def build_llm():
    # 1. Use internal Anthropic Foundry endpoint if configured locally
    foundry_url = os.getenv("ANTHROPIC_FOUNDRY_BASE_URL")
    foundry_key = os.getenv("ANTHROPIC_FOUNDRY_API_KEY")
    if foundry_url and foundry_key:
        from langchain_anthropic import ChatAnthropic

        return ChatAnthropic(
            base_url=foundry_url,
            api_key=foundry_key,
            model=os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5"),
            temperature=0.0,
        )

    # 2. Default: OpenAI-compatible vLLM / Ollama endpoint (public repo & CI)
    return ChatOpenAI(
        base_url=os.getenv("LLM_BASE_URL", "http://localhost:11434/v1"),
        api_key=os.getenv("LLM_API_KEY", "not-needed"),
        model=os.getenv("LLM_MODEL", "qwen4:35b-a3b"),  # "qwen2.5:7b"
        temperature=0.0,
    )


async def run_triage(user_prompt: str) -> str:
    llm = build_llm()

    client = MultiServerMCPClient(
        {
            "rag_mcp_ops": {
                "command": "uv",
                "args": ["run", "python", "-m", "services.mcp_server.server"],
                "transport": "stdio",
            }
        }
    )

    tools = await client.get_tools()
    # agent = create_react_agent(llm, tools)
    agent = create_agent(llm, tools)

    system_msg = (
        "You are a Senior Windows Systems & Kernel Triage Engineer. "
        "Always gather deterministic evidence first using your WinDbg MCP tools. "
        "You have high-level tools (analyze_dump_triage, inspect_memory_and_footprint, "
        "inspect_threads_and_locks) as well as composable driver/memory probes "
        "(list_loaded_modules, inspect_pe_sections, inspect_pe_load_config, "
        "measure_section_residency, rank_section_symbols, get_pool_usage, "
        "probe_array_occupancy, run_cdb_probe). "
        "If a binary (.sys/.exe) path is provided, call inspect_pe_sections and "
        "inspect_pe_load_config on it. If a PDB/symbols path is provided, pass pdb_path "
        "to every WinDbg probe that accepts it. "
        "Check search_past_crashes for matching historical cases and query_windbg_runbooks "
        "for general patterns or driver profiles. "
        "In your final Remediation section, DO NOT instruct the user to run debugger commands "
        "that you already executed—only list concrete code/config fixes and deeper follow-up "
        "commands that require live reproduction or a separate tool call."
    )

    print(
        f"[init] system_msg={len(system_msg)} chars, user_prompt={len(user_prompt)} chars, "
        f"tool_schemas={sum(len(str(t)) for t in tools)} chars ({len(tools)} tools)",
        flush=True,
    )

    total_chars = len(system_msg) + len(user_prompt)
    final_content = ""

    async for event in agent.astream(
        {"messages": [("system", system_msg), ("user", user_prompt)]},
        stream_mode="updates",
    ):
        for node_name, update in event.items():
            for msg in update.get("messages", []):
                content_str = str(getattr(msg, "content", "") or "")
                tool_calls = getattr(msg, "tool_calls", None)

                if tool_calls:
                    for tc in tool_calls:
                        tc_len = len(str(tc))
                        total_chars += tc_len
                        print(
                            f"[{node_name}] -> tool_call: {tc['name']} ({tc_len} chars)",
                            flush=True,
                        )
                elif getattr(msg, "type", "") == "tool":
                    msg_len = len(content_str)
                    total_chars += msg_len
                    preview = content_str[:160].replace("\n", " ")
                    print(
                        f"[{node_name}] <- tool_result: {msg.name} = {msg_len:,} chars "
                        f"(~{msg_len // 4:,} tok) | running={total_chars:,} chars | {preview}...",
                        flush=True,
                    )
                elif content_str:
                    total_chars += len(content_str)
                    final_content = content_str

    return final_content

    # result = await agent.ainvoke(
    #     {
    #         "messages": [
    #             ("system", system_msg),
    #             ("user", user_prompt),
    #         ]
    #     }
    # )
    # return result["messages"][-1].content


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run agentic WinDbg crash, leak, and memory footprint triage via MCP + RAG."
    )
    parser.add_argument(
        "--dump",
        required=True,
        help="Dump filename (relative to TARGET_DUMP_DIR) or path to a .dmp / .txt transcript.",
    )
    parser.add_argument(
        "--symptom",
        required=True,
        help="Observed symptom (e.g., 'Heap climbs steadily while active_sessions is 0').",
    )
    parser.add_argument(
        "--mode",
        choices=["auto", "crash", "kernel_pool", "user_heap", "race"],
        default="auto",
        help="Optional triage focus hint.",
    )
    parser.add_argument(
        "--binary",
        default=None,
        help="Optional path to .sys or .exe binary (enables dumpbin /headers & /loadconfig).",
    )
    parser.add_argument(
        "--pdb",
        default=None,
        help="Optional path to .pdb file or symbol directory (enables private symbol resolution).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    prompt_lines = [
        f"Investigate the target dump/transcript: `{args.dump}`",
        f"Observed symptom: {args.symptom}",
    ]
    if args.binary:
        prompt_lines.append(f"Binary (.sys/.exe): `{args.binary}`")
    if args.pdb:
        prompt_lines.append(f"PDB / symbols: `{args.pdb}`")
    if args.mode != "auto":
        prompt_lines.append(f"Preferred diagnostic focus: {args.mode}")
    prompt_lines.append(
        "Use your WinDbg MCP tools to gather evidence, check past crash cases and runbooks "
        "via RAG, and provide a concise root-cause diagnosis with remediation steps."
    )
    prompt = "\n".join(prompt_lines)
    print(asyncio.run(run_triage(prompt)))


if __name__ == "__main__":
    main()
