"""main.py - the terminal interface (Typer + Rich).

Flow (matches the proposal): menu -> scope check -> run the chosen module
-> store results -> build the report.

Provides both an interactive menu (`python main.py menu`) and direct
sub-commands (`recon`, `credential`, `stego`, `doctor`) so the toolkit can
be scripted and tested without typing at a prompt.
"""
from __future__ import annotations

import os

import typer
from rich.console import Console
from rich.table import Table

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


@app.command()
def menu(config: str = typer.Option(None, "--config")):
    """Interactive menu (the default run mode)."""
    cfg = scope.load_config(config)
    con = db.connect()
    db.init_db(con)
    console.print("[bold]Integrated Security Assessment Toolkit[/bold]")
    console.print("1) Recon   2) Credential   3) Stego   4) Doctor   0) Quit")
    choice = input("Choose: ").strip()

    if choice == "4":
        doctor()
        return
    if choice in ("0", "", "q"):
        return

    if choice == "1":
        target = input("Target (domain or IP): ").strip()
        try:
            scope.check_scope(target, cfg, con, "recon")
        except scope.ScopeError as e:
            console.print(f"[red]{e}[/red]")
            return
        nmap_only = target in (cfg.get("nmap_only_targets", []) or [])
        sid = db.new_session(con, target, "recon")
        recon.run_all(target, cfg, con, sid, nmap_only=nmap_only)
        _finish(con, sid, cfg)
    elif choice == "2":
        hf = input("Path to hash file: ").strip()
        sid = db.new_session(con, os.path.basename(hf), "credential")
        credential.run_all(hf, cfg, con, sid)
        _finish(con, sid, cfg)
    elif choice == "3":
        p = input("Path to image/audio file: ").strip()
        sid = db.new_session(con, os.path.basename(p), "stego")
        stego.run_all(p, cfg, con, sid)
        _finish(con, sid, cfg)
    else:
        console.print("[yellow]Unknown choice.[/yellow]")


if __name__ == "__main__":
    app()
