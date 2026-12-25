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
import tlog
from runner import tool_available
from modules import recon, credential, stego

APP_NAME = "TRIAD"
APP_TAGLINE = "Security Assessment Toolkit"
APP_TEAM = "Durbol Shikari"
APP_VERSION = "1.0.0"

# Rich colour per severity, for the terminal findings table.
_SEV_STYLE = {"critical": "bold white on red", "high": "red",
              "medium": "yellow", "low": "cyan", "info": "dim"}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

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


def _severity_summary(con, sid: int) -> str:
    counts = db.severity_counts(con, sid)
    total = sum(counts.values())
    parts = []
    for s in ("critical", "high", "medium", "low", "info"):
        if counts.get(s):
            parts.append(f"[{_SEV_STYLE.get(s,'')}] {s}: {counts[s]} [/]")
    return f"{total} finding(s)" + ("  —  " + "  ".join(parts) if parts else "")


def _print_findings(con, sid: int) -> None:
    rows = db.get_findings(con, sid)
    table = Table(title=f"Findings ({len(rows)})")
    for col in ("Severity", "Tool", "Host", "Port", "Finding", "Detail"):
        table.add_column(col)
    table.columns[-1].overflow = "fold"
    table.columns[-1].max_width = 48
    for f in sorted(rows, key=lambda r: _SEV_RANK.get((r.get("severity") or "info"), 5)):
        sev = f.get("severity", "") or "info"
        table.add_row(f"[{_SEV_STYLE.get(sev,'')}]{sev}[/]", f.get("tool", ""),
                      f.get("host", ""), str(f.get("port", "")),
                      f.get("name", ""), f.get("detail", "") or "")
    console.print(table)
    console.print(_severity_summary(con, sid))


def _open_file(path: str) -> None:
    """Best-effort open a file in the desktop default app."""
    import shutil
    import subprocess
    opener = shutil.which("xdg-open") or shutil.which("open")
    if not opener:
        console.print("[dim]No file opener found; open it manually.[/dim]")
        return
    try:
        subprocess.Popen([opener, path],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        console.print(f"[green]Opening[/green] {path}")
    except Exception as e:
        console.print(f"[yellow]Could not open it:[/yellow] {e}")


def _emit(con, sid: int, cfg: dict, mode: str, interactive: bool = False) -> None:
    """Deliver results in the chosen mode: terminal | report | both."""
    sess = db.get_session(con, sid) or {}
    counts = db.severity_counts(con, sid)
    if mode in ("terminal", "both"):
        _print_findings(con, sid)
    html_path = None
    if mode in ("report", "both"):
        paths = report.build(con, sid, cfg)
        html_path = paths["html"]
        console.print(f"\n[green]Report saved[/green] "
                      f"(summary: {paths['summary_source']}):")
        for k in ("json", "markdown", "html"):
            console.print(f"  {k:9} {paths[k]}")
    if mode == "terminal":
        console.print("[dim]Terminal-only — no files written.[/dim]")
    tlog.log(f"{sess.get('module','?')} target={sess.get('target','?')} "
             f"output={mode} findings={sum(counts.values())} "
             f"({', '.join(f'{k}:{v}' for k, v in counts.items())})")
    if interactive and html_path and Confirm_ask("Open the HTML report now?"):
        _open_file(html_path)


def Confirm_ask(msg: str) -> bool:
    from rich.prompt import Confirm
    try:
        return Confirm.ask(msg, default=False)
    except Exception:
        return False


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
    console.print(f"[bright_magenta]  by {APP_TEAM}[/bright_magenta]  "
                  f"[dim]v{APP_VERSION}[/dim]")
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

def _show_notes(notes) -> None:
    """Print per-tool run notes (what ran, what was skipped and why)."""
    if isinstance(notes, str):
        notes = [notes]
    notes = [n for n in (notes or []) if n]
    if not notes:
        return
    console.print("[dim]Run log:[/dim]")
    for n in notes:
        mark = "[yellow]•[/yellow]" if "skip" in n.lower() else "[green]•[/green]"
        console.print(f"  {mark} {n}")


# Recon / full assessment can return hundreds of rows (subdomains, ports,
# paths), so those modules write a report instead of flooding the terminal.
# What the terminal still shows is this one-line overview of the surface.
_SURFACE_LABEL = {
    "subfinder": "subdomains",
    "dnsx": "resolved",
    "httpx": "live hosts",
    "nmap": "open ports",
    "ffuf": "paths",
    "nuclei": "vulns",
}
_SURFACE_ORDER = ["subfinder", "dnsx", "httpx", "nmap", "ffuf", "nuclei"]


def _attack_surface_summary(con, sid) -> str | None:
    """Condense a recon run into one line: counts per tool, worst first."""
    from collections import Counter
    findings = db.get_findings(con, sid)
    if not findings:
        return None
    by_tool = Counter((f.get("tool") or "").lower() for f in findings)
    parts: list[str] = []
    for tool in _SURFACE_ORDER:
        n = by_tool.get(tool, 0)
        if not n:
            continue
        label = _SURFACE_LABEL[tool]
        if tool == "nuclei":
            sev = Counter(
                (f.get("severity") or "").lower() for f in findings
                if (f.get("tool") or "").lower() == "nuclei")
            hi = sev.get("critical", 0) + sev.get("high", 0)
            parts.append(f"{n} {label}" + (f" ({hi} high+)" if hi else ""))
        else:
            parts.append(f"{n} {label}")
    for tool, n in by_tool.items():
        if tool and tool not in _SURFACE_LABEL:
            parts.append(f"{n} {tool}")
    return " · ".join(parts) if parts else None


def _print_surface(con, sid) -> None:
    line = _attack_surface_summary(con, sid)
    if line:
        console.print(f"\n[bold cyan]Attack surface:[/bold cyan] {line}")
    else:
        console.print("\n[dim]Attack surface: nothing found.[/dim]")


def _emit_recon(con, sid, cfg, mode: str | None = None,
                interactive: bool = False) -> None:
    """Deliver a recon/full run. Always print the one-line surface summary
    to the terminal. Then, unless the caller forced a mode, only write a
    report when there is something to report — an empty scan should not
    leave a file the user opens just to find nothing."""
    _print_surface(con, sid)
    if mode is not None:          # caller/CLI asked for a specific mode
        _emit(con, sid, cfg, mode, interactive=interactive)
        return
    total = sum(db.severity_counts(con, sid).values())
    if total == 0:
        console.print("[dim]Nothing found — no report generated.[/dim]")
        sess = db.get_session(con, sid) or {}
        tlog.log(f"{sess.get('module','?')} target={sess.get('target','?')} "
                 f"output=none findings=0")
        return
    _emit(con, sid, cfg, "report", interactive=interactive)


def _menu_recon(cfg, con) -> None:
    sel = _tool_menu("Reconnaissance", recon.RECON_TOOLS,
                     "Full recon (all applicable tools)")
    if sel is None:
        return
    target = _ask_target(cfg)
    if not target:
        return
    # Warn early if a single tool can't apply to this target type.
    if sel != "all":
        ok, reason = recon.applicable(sel, target)
        if not ok:
            console.print(f"[yellow]⚠ {reason}[/yellow]")
            return
    # Recon output is large, so it always goes to a report; the terminal
    # shows only the run log + a one-line attack-surface overview.
    sid = db.new_session(con, target, f"recon:{sel}")
    label = "full recon" if sel == "all" else sel
    with console.status(f"[cyan]Running {label} on {target}...[/cyan]"):
        if sel == "all":
            notes = recon.run_all(target, cfg, con, sid)
        else:
            notes = recon.run_single(sel, target, cfg, con, sid)
    _show_notes(notes)
    _emit_recon(con, sid, cfg, interactive=True)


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
    if not os.path.isfile(hf):
        console.print(f"[red]File not found:[/red] {hf}")
        return
    mode = _ask_output(cfg)
    sid = db.new_session(con, os.path.basename(hf), "credential")
    with console.status("[cyan]Working on hashes...[/cyan]"):
        credential.run_all(hf, cfg, con, sid, crack=(pick == "1"))
    _emit(con, sid, cfg, mode, interactive=True)


def _menu_stego(cfg, con) -> None:
    sel = _tool_menu("Steganography", stego.STEGO_TOOLS,
                     "Full sweep (all checks)")
    if sel is None:
        return
    path = Prompt.ask("Path to the image/audio file").strip()
    if not path:
        return
    if not os.path.isfile(path):
        console.print(f"[red]File not found:[/red] {path}")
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
    _emit(con, sid, cfg, mode, interactive=True)


FULL_ASSESSMENT_BLURB = (
    "Full assessment runs an automated, end-to-end scan of one host:\n"
    "  it fingerprints open services, then tests them for known\n"
    "  vulnerabilities and weak configurations, and compiles the results\n"
    "  into a single prioritised report. Tools are selected automatically\n"
    "  based on the target and the services found.")


def _menu_full(cfg, con) -> None:
    """Full assessment of a host = every applicable recon tool."""
    console.print(f"[cyan]{FULL_ASSESSMENT_BLURB}[/cyan]\n")
    target = _ask_target(cfg)
    if not target:
        return
    # Full assessment is the largest run, so it always writes a report.
    sid = db.new_session(con, target, "full")
    with console.status(f"[cyan]Assessing {target} — discovering and "
                        f"testing services...[/cyan]"):
        notes = recon.run_all(target, cfg, con, sid)
    _show_notes(notes)
    _emit_recon(con, sid, cfg, interactive=True)


def _history(con) -> None:
    sessions = db.list_sessions(con, limit=20)
    if not sessions:
        console.print("[dim]No scans yet.[/dim]")
        return
    table = Table(title="Scan history (most recent first)")
    for col in ("#", "When", "Module", "Target", "Findings"):
        table.add_column(col)
    for s in sessions:
        table.add_row(str(s["id"]), s.get("started", ""), s.get("module", ""),
                      s.get("target", ""), str(s.get("findings", 0)))
    console.print(table)


def _about() -> None:
    console.print()
    for i, ln in enumerate(_figlet(APP_NAME)):
        console.print(Text(ln, style=f"bold {_GRADIENT[i % len(_GRADIENT)]}"))
    console.print(f"[bold]{APP_TAGLINE}[/bold]  v{APP_VERSION}")
    console.print(f"[bright_magenta]by {APP_TEAM}[/bright_magenta]")
    console.print(
        "\nThree modules, orchestrating standard open-source tools:\n"
        "  • [cyan]Reconnaissance[/cyan]  — nmap, ffuf, nuclei, subfinder, httpx\n"
        "  • [cyan]Credential recovery[/cyan] — name-that-hash, hashcat, John\n"
        "  • [cyan]Steganography[/cyan]   — exiftool, binwalk, zsteg, steghide/stegseek\n"
        "\nResults are stored in SQLite and written up as JSON/Markdown/HTML\n"
        "with an AI-assisted (or rule-based) summary.")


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
        table.add_row("1", "Reconnaissance       Discover and scan a host or domain")
        table.add_row("2", "Credential recovery  Identify and recover password hashes")
        table.add_row("3", "Steganography        Inspect a file for hidden data")
        table.add_row("4", "Full assessment      Automated end-to-end scan of a host")
        table.add_row("5", "Tools status         Check which tools are installed")
        table.add_row("6", "Saved reports        Open a previous report")
        table.add_row("7", "Scan history         Review past runs")
        table.add_row("8", "About                Version and project info")
        table.add_row("0", "Quit")
        console.print(table)
        choice = Prompt.ask(
            "Select", default="0",
            choices=["1", "2", "3", "4", "5", "6", "7", "8", "0"])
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
            elif choice == "7":
                _history(con)
            elif choice == "8":
                _about()
        except KeyboardInterrupt:
            console.print("\n[yellow]Cancelled.[/yellow]")
        console.input("\n[dim]Press Enter to continue...[/dim]")


# ------------------------------------------------------------ sub-commands

@app.command(name="recon")
def recon_cmd(
    target: str,
    tool: str = typer.Option("all", help="all | nmap | ffuf | nuclei | subfinder | dnsx | httpx"),
    output: str = typer.Option(None, help="terminal | report | both"),
    config: str = typer.Option(None, "--config"),
):
    """Reconnaissance against a target (whole pipeline or a single tool)."""
    cfg = scope.load_config(config)
    ok, reason = scope.is_allowed(target, cfg)
    if not ok:
        console.print(f"[red]Refused:[/red] {reason}")
        raise typer.Exit(code=1)
    if tool != "all" and tool not in recon.RECON_TOOLS:
        console.print(f"[red]Unknown tool:[/red] {tool}")
        raise typer.Exit(code=1)
    con = db.connect()
    db.init_db(con)
    sid = db.new_session(con, target, f"recon:{tool}")
    if tool == "all":
        notes = recon.run_all(target, cfg, con, sid)
    else:
        notes = recon.run_single(tool, target, cfg, con, sid)
    _show_notes(notes)
    # Recon defaults to report-only-if-findings; --output still overrides.
    _emit_recon(con, sid, cfg,
                mode=_resolve_output(cfg, output) if output else None)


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
def history():
    """Show recent scans recorded in the database."""
    con = db.connect()
    db.init_db(con)
    _history(con)


@app.command()
def about():
    """Show version and what TRIAD does."""
    _about()


@app.command()
def menu(config: str = typer.Option(None, "--config")):
    """Launch the interactive menu (also the default with no command)."""
    _menu_loop(config)


def _version_cb(value: bool):
    if value:
        console.print(f"{APP_NAME} v{APP_VERSION}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def _default(
    ctx: typer.Context,
    config: str = typer.Option(None, "--config"),
    version: bool = typer.Option(False, "--version", callback=_version_cb,
                                 is_eager=True, help="Show version and exit"),
):
    """With no sub-command, open the interactive menu."""
    if ctx.invoked_subcommand is None:
        _menu_loop(config)


if __name__ == "__main__":
    app()
