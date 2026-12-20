"""main.py - TRIAD's terminal interface (Typer + Rich).

Two ways to use it:
  * Interactive menu (default): run `./run.sh` or `python main.py`.
    Pick a module, pick a single tool or a full run, choose whether you
    want terminal output or a saved report.
  * Sub-commands for scripting/CI: `recon`, `credential`, `stego`, `tools`.

Design: the interface is a thin layer over the modules. Each module
exposes individual tools (so you can run just nmap, or just ffuf) and a
full run. Output can be terminal-only, report files, or both.
"""
from __future__ import annotations

import glob
import os
import sys
import time

import typer
from rich.console import Console
from rich.table import Table
from rich.prompt import Prompt
from rich.text import Text

import db
import scope
import report
from runner import tool_available
from modules import recon, credential, stego

APP_NAME = "TRIAD"
APP_TAGLINE = "Security Assessment Toolkit"

app = typer.Typer(add_completion=False, help=f"{APP_NAME} - {APP_TAGLINE}")
console = Console()

# Security tools TRIAD orchestrates, grouped for the status view.
TOOL_GROUPS = {
    "Reconnaissance": ["nmap", "ffuf", "nuclei", "subfinder", "dnsx", "httpx"],
    "Credential recovery": ["hashcat", "john"],
    "Steganography": ["exiftool", "binwalk", "zsteg", "steghide", "stegseek"],
}


# ---------------------------------------------------------------- helpers

def _name_that_hash_ok() -> bool:
    if tool_available("nth"):
        return True
    try:
        import name_that_hash  # noqa: F401
        return True
    except Exception:
        return False


def _tool_found(name: str) -> bool:
    if name == "binwalk":
        return tool_available("binwalk") or tool_available("binwalk3")
    return tool_available(name)


def _print_findings(con, sid: int) -> None:
    rows = db.get_findings(con, sid)
    table = Table(title=f"Findings ({len(rows)})")
    for col in ("Severity", "Tool", "Host", "Port", "Finding"):
        table.add_column(col)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in sorted(rows, key=lambda r: order.get((r.get("severity") or "info"), 5)):
        table.add_row(f.get("severity", ""), f.get("tool", ""),
                      f.get("host", ""), str(f.get("port", "")),
                      f.get("name", ""))
    console.print(table)


def _emit(con, sid: int, cfg: dict, mode: str) -> None:
    """Deliver results in the chosen mode: terminal | report | both."""
    if mode in ("terminal", "both"):
        _print_findings(con, sid)
    if mode in ("report", "both"):
        paths = report.build(con, sid, cfg)
        console.print(f"\n[green]Report saved[/green] "
                      f"(summary: {paths['summary_source']}):")
        for k in ("json", "markdown", "html"):
            console.print(f"  {k:9} {paths[k]}")
    if mode == "terminal":
        console.print("[dim]Terminal-only — no files written.[/dim]")


def _resolve_output(cfg: dict, override: str | None = None) -> str:
    val = (override or cfg.get("output") or "both").lower()
    return val if val in ("terminal", "report", "both") else "both"


# ---------------------------------------------------------------- banner

_GRADIENT = ["bright_cyan", "cyan", "bright_blue", "blue",
             "magenta", "bright_magenta"]


def _figlet(name: str) -> list[str]:
    try:
        import pyfiglet
        return pyfiglet.figlet_format(name, font="ansi_shadow").rstrip("\n").splitlines()
    except Exception:
        return [f"=== {name} ==="]


def _animated_banner() -> None:
    """Launch banner: the name in ASCII art, revealed line by line with a
    colour gradient. Animates only on a real terminal."""
    animate = sys.stdout.isatty()
    console.print()
    for i, ln in enumerate(_figlet(APP_NAME)):
        console.print(Text(ln, style=f"bold {_GRADIENT[i % len(_GRADIENT)]}"))
        if animate:
            time.sleep(0.05)
    tag = f"  {APP_TAGLINE}"
    if animate:
        t = Text()
        for ch in tag:
            t.append(ch, style="dim")
            console.print(t, end="\r")
            time.sleep(0.01)
        console.print()
    else:
        console.print(Text(tag, style="dim"))
    console.rule(style="bright_blue")


# ------------------------------------------------------------ tools view

@app.command()
def tools() -> None:
    """Show which security tools are installed."""
    table = Table(title="Tool status")
    table.add_column("Module", style="cyan")
    table.add_column("Tool")
    table.add_column("Status")
    for group, names in TOOL_GROUPS.items():
        first = True
        for n in names:
            ok = _tool_found(n)
            table.add_row(group if first else "", n,
                          "[green]installed[/green]" if ok else "[red]missing[/red]")
            first = False
        # name-that-hash sits in the credential group (Python module)
        if group == "Credential recovery":
            ok = _name_that_hash_ok()
            table.add_row("", "name-that-hash",
                          "[green]installed[/green]" if ok else "[red]missing[/red]")
    console.print(table)


# ---------------------------------------------------- interactive prompts

def _ask_target(cfg: dict) -> str | None:
    target = Prompt.ask("Target (IP or hostname)").strip()
    if not target:
        return None
    ok, reason = scope.is_allowed(target, cfg)
    if not ok:
        console.print(f"[red]Refused:[/red] {reason}")
        return None
    return target


def _ask_output(cfg: dict) -> str:
    default = _resolve_output(cfg)
    choice = Prompt.ask("Output", choices=["terminal", "report", "both"],
                        default=default)
    return choice


def _tool_menu(title: str, tools_desc: dict, full_label: str) -> str | None:
    """Show a tool picker. Returns 'all', a tool name, or None (back)."""
    table = Table(title=title, show_header=False, box=None)
    table.add_column(justify="right", style="bold cyan")
    table.add_column()
    table.add_row("1", f"[bold]{full_label}[/bold]")
    keys = list(tools_desc)
    for i, k in enumerate(keys, start=2):
        table.add_row(str(i), f"{k:10} — {tools_desc[k]}")
    table.add_row("0", "back")
    console.print(table)
    choices = ["0", "1"] + [str(i) for i in range(2, len(keys) + 2)]
    pick = Prompt.ask("Choose", choices=choices, default="1")
    if pick == "0":
        return None
    if pick == "1":
        return "all"
    return keys[int(pick) - 2]


# ------------------------------------------------------------ menu actions

def _menu_recon(cfg, con) -> None:
    sel = _tool_menu("Reconnaissance", recon.RECON_TOOLS,
                     "Full recon (all applicable tools)")
    if sel is None:
        return
    target = _ask_target(cfg)
    if not target:
        return
    mode = _ask_output(cfg)
    sid = db.new_session(con, target, f"recon:{sel}")
    label = "full recon" if sel == "all" else sel
    with console.status(f"[cyan]Running {label} on {target}...[/cyan]"):
        if sel == "all":
            recon.run_all(target, cfg, con, sid)
        else:
            recon.run_single(sel, target, cfg, con, sid)
    _emit(con, sid, cfg, mode)


def _menu_credential(cfg, con) -> None:
    table = Table(title="Credential recovery", show_header=False, box=None)
    table.add_column(justify="right", style="bold cyan")
    table.add_column()
    table.add_row("1", "[bold]Identify + crack[/bold] (hashcat / John)")
    table.add_row("2", "Identify hash type only")
    table.add_row("0", "back")
    console.print(table)
    pick = Prompt.ask("Choose", choices=["0", "1", "2"], default="1")
    if pick == "0":
        return
    hf = Prompt.ask("Path to the hash file").strip()
    if not hf:
        return
    mode = _ask_output(cfg)
    sid = db.new_session(con, os.path.basename(hf), "credential")
    with console.status("[cyan]Working on hashes...[/cyan]"):
        credential.run_all(hf, cfg, con, sid, crack=(pick == "1"))
    _emit(con, sid, cfg, mode)


def _menu_stego(cfg, con) -> None:
    sel = _tool_menu("Steganography", stego.STEGO_TOOLS,
                     "Full sweep (all checks)")
    if sel is None:
        return
    path = Prompt.ask("Path to the image/audio file").strip()
    if not path:
        return
    pw = None
    if sel in ("all", "steghide"):
        pw = Prompt.ask("steghide password (blank = try a wordlist)",
                        default="", show_default=False).strip() or None
    mode = _ask_output(cfg)
    sid = db.new_session(con, os.path.basename(path), f"stego:{sel}")
    with console.status("[cyan]Inspecting file...[/cyan]"):
        if sel == "all":
            stego.run_all(path, cfg, con, sid, password=pw)
        else:
            stego.run_single(sel, path, cfg, con, sid, password=pw)
    _emit(con, sid, cfg, mode)


def _menu_full(cfg, con) -> None:
    """Full assessment of a host = every applicable recon tool."""
    target = _ask_target(cfg)
    if not target:
        return
    mode = _ask_output(cfg)
    sid = db.new_session(con, target, "full")
    with console.status(f"[cyan]Full assessment of {target} "
                        f"(nmap + ffuf + nuclei)...[/cyan]"):
        recon.run_all(target, cfg, con, sid)
    _emit(con, sid, cfg, mode)


def _list_reports() -> None:
    files = sorted(glob.glob(os.path.join(
        os.path.dirname(__file__), "data", "report_session_*.html")))
    if not files:
        console.print("[dim]No reports yet — run a scan first.[/dim]")
        return
    table = Table(title="Saved reports")
    table.add_column("Report file")
    for f in files:
        table.add_row(f)
    console.print(table)


def _menu_loop(config: str | None = None) -> None:
    cfg = scope.load_config(config)
    con = db.connect()
    db.init_db(con)
    _animated_banner()
    first = True
    while True:
        if not first:
            console.rule(f"[bright_blue]{APP_NAME}[/bright_blue]", style="bright_blue")
        first = False
        table = Table(show_header=False, box=None, pad_edge=False)
        table.add_column(justify="right", style="bold cyan")
        table.add_column()
        table.add_row("1", "Reconnaissance      (nmap / ffuf / nuclei / …)")
        table.add_row("2", "Credential recovery (identify & crack hashes)")
        table.add_row("3", "Steganography       (inspect an image / audio file)")
        table.add_row("4", "Full assessment     (all recon tools on a host)")
        table.add_row("5", "Tools status")
        table.add_row("6", "Saved reports")
        table.add_row("0", "Quit")
        console.print(table)
        choice = Prompt.ask("Select", choices=["1", "2", "3", "4", "5", "6", "0"],
                            default="0")
        if choice == "0":
            console.print("[dim]Goodbye.[/dim]")
            return
        try:
            if choice == "1":
                _menu_recon(cfg, con)
            elif choice == "2":
                _menu_credential(cfg, con)
            elif choice == "3":
                _menu_stego(cfg, con)
            elif choice == "4":
                _menu_full(cfg, con)
            elif choice == "5":
                tools()
            elif choice == "6":
                _list_reports()
        except KeyboardInterrupt:
            console.print("\n[yellow]Cancelled.[/yellow]")
        console.input("\n[dim]Press Enter to continue...[/dim]")


# ------------------------------------------------------------ sub-commands

@app.command(name="recon")
def recon_cmd(
    target: str,
    tool: str = typer.Option("all", help="all | nmap | ffuf | nuclei | subfinder | httpx"),
    output: str = typer.Option(None, help="terminal | report | both"),
    config: str = typer.Option(None, "--config"),
):
    """Reconnaissance against a target (whole pipeline or a single tool)."""
    cfg = scope.load_config(config)
    ok, reason = scope.is_allowed(target, cfg)
    if not ok:
        console.print(f"[red]Refused:[/red] {reason}")
        raise typer.Exit(code=1)
    con = db.connect()
    db.init_db(con)
    sid = db.new_session(con, target, f"recon:{tool}")
    if tool == "all":
        recon.run_all(target, cfg, con, sid)
    elif not recon.run_single(tool, target, cfg, con, sid):
        console.print(f"[red]Unknown tool:[/red] {tool}")
        raise typer.Exit(code=1)
    _emit(con, sid, cfg, _resolve_output(cfg, output))


@app.command(name="credential")
def credential_cmd(
    hash_file: str,
    crack: bool = typer.Option(True, help="also try to crack (off = identify only)"),
    output: str = typer.Option(None, help="terminal | report | both"),
    config: str = typer.Option(None, "--config"),
):
    """Identify (and optionally crack) hashes from a file."""
    cfg = scope.load_config(config)
    con = db.connect()
    db.init_db(con)
    sid = db.new_session(con, os.path.basename(hash_file), "credential")
    credential.run_all(hash_file, cfg, con, sid, crack=crack)
    _emit(con, sid, cfg, _resolve_output(cfg, output))


@app.command(name="stego")
def stego_cmd(
    path: str,
    tool: str = typer.Option("all", help="all | exiftool | binwalk | zsteg | steghide"),
    password: str = typer.Option(None, help="steghide password if known"),
    output: str = typer.Option(None, help="terminal | report | both"),
    config: str = typer.Option(None, "--config"),
):
    """Inspect an image/audio file for hidden data."""
    cfg = scope.load_config(config)
    con = db.connect()
    db.init_db(con)
    sid = db.new_session(con, os.path.basename(path), f"stego:{tool}")
    if tool == "all":
        stego.run_all(path, cfg, con, sid, password=password)
    elif not stego.run_single(tool, path, cfg, con, sid, password=password):
        console.print(f"[red]Unknown tool:[/red] {tool}")
        raise typer.Exit(code=1)
    _emit(con, sid, cfg, _resolve_output(cfg, output))


@app.command()
def menu(config: str = typer.Option(None, "--config")):
    """Launch the interactive menu (also the default with no command)."""
    _menu_loop(config)


@app.callback(invoke_without_command=True)
def _default(ctx: typer.Context, config: str = typer.Option(None, "--config")):
    """With no sub-command, open the interactive menu."""
    if ctx.invoked_subcommand is None:
        _menu_loop(config)


if __name__ == "__main__":
    app()
