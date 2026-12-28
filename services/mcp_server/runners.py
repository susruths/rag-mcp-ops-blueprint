"""Safe subprocess runners for cdb.exe and dumpbin.exe.

Keeps tool discovery, temporary script/log handling, and timeouts isolated from
parsers.py and server.py.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

DEFAULT_SYMBOL_PATH = "srv*C:\\Symbols*https://msdl.microsoft.com/download/symbols"

_CDB_CANDIDATES = (
    r"C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe",
    r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
    r"C:\Program Files\Windows Kits\11\Debuggers\x64\cdb.exe",
)


def resolve_cdb_path(explicit_path: str | None = None) -> str:
    """Resolve cdb.exe from argument, CDB_PATH env var, common WDK paths, or PATH."""
    for candidate in (explicit_path, os.getenv("CDB_PATH"), *_CDB_CANDIDATES):
        if candidate and Path(candidate).is_file():
            return candidate
    if found := shutil.which("cdb.exe"):
        return found
    raise FileNotFoundError(
        "cdb.exe not found. Set CDB_PATH in .env or install Debugging Tools for Windows."
    )


def resolve_dumpbin_path(explicit_path: str | None = None) -> str:
    """Resolve dumpbin.exe from argument, DUMPBIN_PATH env var, vswhere, or PATH."""
    for candidate in (explicit_path, os.getenv("DUMPBIN_PATH")):
        if candidate and Path(candidate).is_file():
            return candidate

    vswhere = Path(
        r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"
    )
    if vswhere.is_file():
        res = subprocess.run(
            [str(vswhere), "-latest", "-property", "installationPath"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        install_root = res.stdout.strip()
        if install_root:
            msvc_dir = Path(install_root) / "VC" / "Tools" / "MSVC"
            if msvc_dir.is_dir():
                matches = sorted(
                    msvc_dir.glob("*/bin/Hostx64/x64/dumpbin.exe"), reverse=True
                )
                if matches:
                    return str(matches[0])

    if found := shutil.which("dumpbin.exe"):
        return found
    raise FileNotFoundError(
        "dumpbin.exe not found. Set DUMPBIN_PATH in .env or run from a VS Developer shell."
    )


def build_symbol_path(
    pdb_path: str | None = None, base_symbol_path: str | None = None
) -> str:
    """Prepend a local .pdb directory to the configured WinDbg symbol path."""
    base = base_symbol_path or os.getenv("SYMBOL_PATH") or DEFAULT_SYMBOL_PATH
    if not pdb_path:
        return base
    p = Path(pdb_path)
    pdb_dir = str(p.parent if p.is_file() else p)
    return f"{pdb_dir};{base}"


def run_cdb(
    dump_path: str,
    commands: list[str],
    *,
    pdb_path: str | None = None,
    symbol_path: str | None = None,
    cdb_path: str | None = None,
    timeout_sec: int = 180,
) -> str:
    """Execute WinDbg commands against a dump via -cf and return the captured log."""
    if not Path(dump_path).is_file():
        raise FileNotFoundError(f"Dump file not found: {dump_path}")

    cdb = resolve_cdb_path(cdb_path)
    eff_sym = build_symbol_path(pdb_path=pdb_path, base_symbol_path=symbol_path)

    with tempfile.TemporaryDirectory(prefix="rag_mcp_cdb_") as tmp_dir:
        script_file = Path(tmp_dir) / "commands.txt"
        log_file = Path(tmp_dir) / "output.log"
        script_file.write_text("\n".join([*commands, "q"]) + "\n", encoding="ascii")

        args = [
            cdb,
            "-z",
            dump_path,
            "-y",
            eff_sym,
            "-logo",
            str(log_file),
            "-cf",
            str(script_file),
        ]
        subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        return (
            log_file.read_text(encoding="utf-8", errors="replace")
            if log_file.is_file()
            else ""
        )


def run_dumpbin(
    sys_path: str,
    flag: str,
    *,
    dumpbin_path: str | None = None,
    timeout_sec: int = 60,
) -> str:
    """Run `dumpbin.exe <flag> <sys_path>` and return stdout."""
    if not Path(sys_path).is_file():
        raise FileNotFoundError(f"Binary not found: {sys_path}")

    dumpbin = resolve_dumpbin_path(dumpbin_path)
    res = subprocess.run(
        [dumpbin, flag, sys_path],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        check=False,
    )
    return res.stdout
