"""runner.py - the one safe way the toolkit starts an external tool.

Every external tool (nmap, nuclei, hashcat, exiftool, ...) is started
through run() here. Two rules are enforced in one place:

  1. The command is a LIST of arguments, never a shell string. This
     avoids shell-injection: a target like "a; rm -rf /" is passed as a
     single argument, not interpreted by a shell.
  2. Every run has a timeout. If a tool runs too long it is killed, so
     one slow scan never freezes the program.

This mirrors Python's documented subprocess.run() behaviour.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


@dataclass
class ToolResult:
    """Outcome of one external-tool run."""
    ok: bool            # did it run to completion within the timeout?
    stdout: str         # captured standard output
    stderr: str         # captured standard error
    returncode: int | None
    reason: str = ""    # why ok is False: "timeout", "not_found", "error"


def tool_available(name: str) -> bool:
    """True if the named tool is on PATH. Used to skip gracefully."""
    return shutil.which(name) is not None


def run(cmd_list: list[str], timeout: int,
        input_text: str | None = None) -> ToolResult:
    """Run a tool as an argument list with a timeout.

    Never raises for the ordinary failures (missing tool, timeout,
    non-zero exit): it reports them in the ToolResult so callers can
    decide what to do. This keeps one failing tool from crashing a scan.

    input_text, when given, is written to the tool's standard input - used
    by tools that read their targets from stdin (for example dnsx).
    """
    if not cmd_list:
        return ToolResult(False, "", "", None, "empty_command")

    if not tool_available(cmd_list[0]):
        return ToolResult(False, "", f"tool not found: {cmd_list[0]}",
                          None, "not_found")

    try:
        proc = subprocess.run(
            cmd_list,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return ToolResult(
            ok=(proc.returncode == 0),
            stdout=proc.stdout,
            stderr=proc.stderr,
            returncode=proc.returncode,
            reason="" if proc.returncode == 0 else "error",
        )
    except subprocess.TimeoutExpired:
        return ToolResult(False, "", "", None, "timeout")
    except FileNotFoundError:
        return ToolResult(False, "", f"tool not found: {cmd_list[0]}",
                          None, "not_found")
