"""main.py - the terminal interface (Typer + Rich).

Flow (matches the proposal): menu -> scope check -> run the chosen module
-> store results -> build the report.

Provides both an interactive menu (`python main.py menu`) and direct
sub-commands (`recon`, `credential`, `stego`, `doctor`) so the toolkit can
be scripted and tested without typing at a prompt.
"""
from __future__ import annotations

import os

import glob
import sys
import time

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.text import Text

APP_NAME = "TRIAD"
APP_TAGLINE = "Security Assessment Toolkit"

import db
import scope
import report
from runner import tool_available
from modules import recon, credential, stego

app = typer.Typer(add_completion=False,
                  help="Integrated Security Assessment Toolkit")
console = Console()

ALL_TOOLS = [
    "subfinder", "dnsx", "httpx", "nmap", "ffuf", "nuclei",
    "hashcat", "john",
    "exiftool", "binwalk3", "binwalk", "zsteg", "steghide", "stegseek",
]


def _name_that_hash_ok() -> bool:
    """name-that-hash works via its Python module OR the nth CLI."""
    if tool_available("nth"):
        return True
    try:
        import name_that_hash  # noqa: F401
        return True
    except Exception:
        return False


def _print_findings(con, sid: int) -> None:
    rows = db.get_findings(con, sid)
    table = Table(title=f"Findings (session {sid})")
    for col in ("Sev", "Tool", "Host", "Port", "Finding"):
        table.add_column(col)
    for f in rows:
        table.add_row(f.get("severity", ""), f.get("tool", ""),
                      f.get("host", ""), str(f.get("port", "")),
                      f.get("name", ""))
    console.print(table)
    console.print(f"[dim]{len(rows)} finding(s) stored.[/dim]")


def _finish(con, sid: int, cfg: dict) -> None:
    _print_findings(con, sid)
    paths = report.build(con, sid, cfg)
    console.print(f"[green]Report written[/green] "
                  f"(summary source: {paths['summary_source']}):")
    for k in ("json", "markdown", "html"):
        console.print(f"  {k}: {paths[k]}")


@app.command()
def doctor() -> None:
    """Show which external tools and API keys are available."""
    table = Table(title="Tool availability")
    table.add_column("Tool")
    table.add_column("Status")
    for t in ALL_TOOLS:
        ok = tool_available(t)
        table.add_row(t, "[green]found[/green]" if ok else "[red]missing[/red]")
    # name-that-hash: usable via Python module even without the CLI on PATH.
    nth_ok = _name_that_hash_ok()
    table.add_row("name-that-hash",
                  "[green]found[/green]" if nth_ok else "[red]missing[/red]")
    console.print(table)
    for key in ("GROQ_API_KEY", "GEMINI_API_KEY"):
        present = bool(os.environ.get(key))
        console.print(f"{key}: "
                      + ("[green]set[/green]" if present else "[yellow]not set[/yellow]"))


@app.command(name="recon")
def recon_cmd(target: str,
              yes: bool = typer.Option(False, "--yes",
                                       help="skip the confirm prompt (CI/tests)"),
              config: str = typer.Option(None, "--config")):
    """Run the reconnaissance module against a target."""
    _run_module("recon", target, yes, config)


def _run_module(module_name: str, target: str, yes: bool, config: str | None):
    cfg = scope.load_config(config)
    con = db.connect()
    db.init_db(con)
    confirm = (lambda _t: True) if yes else scope._default_confirm
    try:
        scope.check_scope(target, cfg, con, module_name, confirm_fn=confirm)
    except scope.ScopeError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(code=1)

    nmap_only = target in (cfg.get("nmap_only_targets", []) or [])
    sid = db.new_session(con, target, module_name)
    recon.run_all(target, cfg, con, sid, nmap_only=nmap_only)
    _finish(con, sid, cfg)


@app.command(name="credential")
def credential_cmd(hash_file: str,
                   mode: str = typer.Option(None, help="hashcat -m mode (auto-detected if omitted)"),
                   config: str = typer.Option(None, "--config")):
    """Identify and try to recover hashes from a user-supplied hash file.

    No active-scan scope check: this touches only a local file you provide.
    """
    cfg = scope.load_config(config)
    con = db.connect()
    db.init_db(con)
    sid = db.new_session(con, os.path.basename(hash_file), "credential")
    credential.run_all(hash_file, cfg, con, sid, hashcat_mode=mode)
    _finish(con, sid, cfg)


@app.command(name="stego")
def stego_cmd(path: str,
              password: str = typer.Option(None, help="steghide password if known"),
              config: str = typer.Option(None, "--config")):
    """Inspect a user-supplied image/audio file for hidden data.

    No active-scan scope check: this touches only a local file you provide.
    """
    cfg = scope.load_config(config)
    con = db.connect()
    db.init_db(con)
    sid = db.new_session(con, os.path.basename(path), "stego")
    stego.run_all(path, cfg, con, sid, password=password)
    _finish(con, sid, cfg)


# ---- interactive menu (the friendly, no-typing-commands interface) ----

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")


# A cyan->blue->magenta gradient cycled across the banner's lines.
_GRADIENT = ["bright_cyan", "cyan", "bright_blue", "blue",
             "magenta", "bright_magenta"]


def _figlet(name: str) -> list[str]:
    """Return the ASCII-art lines for name, or a simple fallback."""
    try:
        import pyfiglet
        art = pyfiglet.figlet_format(name, font="ansi_shadow")
        return [ln for ln in art.rstrip("\n").splitlines()]
    except Exception:
        return [f"=== {name} ==="]


def _animated_banner() -> None:
    """Eye-catching launch banner: the name in ASCII art, revealed line by
    line with a colour gradient. Animates only on a real terminal so piped
    runs and tests stay instant."""
    lines = _figlet(APP_NAME)
    animate = sys.stdout.isatty()
    console.print()
    for i, ln in enumerate(lines):
        color = _GRADIENT[i % len(_GRADIENT)]
        console.print(Text(ln, style=f"bold {color}"))
        if animate:
            time.sleep(0.05)
    # tagline with a subtle typed-in reveal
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
    console.print("[dim]  authorised lab use only · scans gated by the allow-list[/dim]")
    console.rule(style="bright_blue")


def _pause() -> None:
    console.input("\n[dim]Press Enter to return to the menu...[/dim]")


def _choose_target(cfg: dict) -> str | None:
    """Let the user pick a target from the allow-list, or type one."""
    allowed = cfg.get("allowed_targets", []) or []
    table = Table(title="Choose a target", show_header=True)
    table.add_column("#", justify="right")
    table.add_column("Target")
    table.add_column("Note")
    nmap_only = set(cfg.get("nmap_only_targets", []) or [])
    for i, t in enumerate(allowed, 1):
        table.add_row(str(i), t, "nmap only" if t in nmap_only else "")
    table.add_row("c", "[dim]type another target[/dim]", "")
    table.add_row("0", "[dim]back[/dim]", "")
    console.print(table)
    choice = Prompt.ask("Pick a target").strip().lower()
    if choice in ("0", ""):
        return None
    if choice == "c":
        return Prompt.ask("Enter target (must be in the allow-list)").strip()
    if choice.isdigit() and 1 <= int(choice) <= len(allowed):
        return allowed[int(choice) - 1]
    console.print("[yellow]Not a valid choice.[/yellow]")
    return None


def _ai_key_note(cfg: dict) -> None:
    provider = (cfg.get("llm", {}) or {}).get("provider", "groq")
    key = "GROQ_API_KEY" if provider == "groq" else "GEMINI_API_KEY"
    if not os.environ.get(key):
        console.print(f"[yellow]Note:[/yellow] {key} is not set — the report "
                      f"will use the built-in rule-based summary (no AI).")


def _do_recon(cfg: dict, con) -> None:
    target = _choose_target(cfg)
    if not target:
        return
    confirm = lambda t: Confirm.ask(
        f"Confirm you OWN or are AUTHORISED to actively scan [bold]{t}[/bold]")
    try:
        scope.check_scope(target, cfg, con, "recon", confirm_fn=confirm)
    except scope.ScopeError as e:
        console.print(f"[red]{e}[/red]")
        return
    _ai_key_note(cfg)
    nmap_only = target in (cfg.get("nmap_only_targets", []) or [])
    sid = db.new_session(con, target, "recon")
    with console.status(f"[cyan]Scanning {target}... "
                        f"(nmap{'' if nmap_only else ' + ffuf + nuclei'})[/cyan]"):
        recon.run_all(target, cfg, con, sid, nmap_only=nmap_only)
    _finish(con, sid, cfg)


def _do_credential(cfg: dict, con) -> None:
    hf = Prompt.ask("Path to the hash file").strip()
    if not hf:
        return
    sid = db.new_session(con, os.path.basename(hf), "credential")
    with console.status("[cyan]Identifying and cracking...[/cyan]"):
        credential.run_all(hf, cfg, con, sid)
    _finish(con, sid, cfg)


def _do_stego(cfg: dict, con) -> None:
    p = Prompt.ask("Path to the image/audio file").strip()
    if not p:
        return
    pw = Prompt.ask("steghide password (leave blank to try a wordlist)",
                    default="", show_default=False).strip() or None
    sid = db.new_session(con, os.path.basename(p), "stego")
    with console.status("[cyan]Inspecting file...[/cyan]"):
        stego.run_all(p, cfg, con, sid, password=pw)
    _finish(con, sid, cfg)


def _list_reports() -> None:
    files = sorted(glob.glob(os.path.join(DATA_DIR, "report_session_*.html")))
    if not files:
        console.print("[dim]No reports yet — run a scan first.[/dim]")
        return
    table = Table(title="Saved reports")
    table.add_column("File")
    for f in files:
        table.add_row(f)
    console.print(table)
    console.print("[dim]Open an HTML file in a browser to view it.[/dim]")


def _menu_loop(config: str | None = None) -> None:
    cfg = scope.load_config(config)
    con = db.connect()
    db.init_db(con)
    _animated_banner()  # the big banner appears once, at launch
    first = True
    while True:
        if not first:
            console.rule(f"[bright_blue]{APP_NAME}[/bright_blue]", style="bright_blue")
        first = False
        table = Table(show_header=False, box=None, pad_edge=False)
        table.add_column(justify="right", style="bold cyan")
        table.add_column()
        table.add_row("1", "Reconnaissance  — scan a lab host (nmap/ffuf/nuclei)")
        table.add_row("2", "Credential recovery — identify & crack a hash file")
        table.add_row("3", "Steganography — inspect an image/audio file")
        table.add_row("4", "Check tools & API keys")
        table.add_row("5", "View saved reports")
        table.add_row("0", "Quit")
        console.print(table)
        choice = Prompt.ask("Select an option",
                            choices=["1", "2", "3", "4", "5", "0"],
                            default="0")
        if choice == "0":
            console.print("[dim]Goodbye.[/dim]")
            return
        try:
            if choice == "1":
                _do_recon(cfg, con)
            elif choice == "2":
                _do_credential(cfg, con)
            elif choice == "3":
                _do_stego(cfg, con)
            elif choice == "4":
                doctor()
            elif choice == "5":
                _list_reports()
        except KeyboardInterrupt:
            console.print("\n[yellow]Cancelled.[/yellow]")
        _pause()


@app.command()
def menu(config: str = typer.Option(None, "--config")):
    """Launch the interactive menu (also the default when no command given)."""
    _menu_loop(config)


@app.callback(invoke_without_command=True)
def _default(ctx: typer.Context,
             config: str = typer.Option(None, "--config")):
    """With no sub-command, open the friendly interactive menu."""
    if ctx.invoked_subcommand is None:
        _menu_loop(config)


if __name__ == "__main__":
    app()
