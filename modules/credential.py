"""modules/credential.py - Module 2: hash identification + recovery.

Works ONLY on a hash file the user supplies. The recon module never calls
it. Two steps:
  1. Identify the hash type with Name-That-Hash (nth -g, JSON output).
  2. Attempt recovery inside a time limit: hashcat (main), John (backup),
     using a test wordlist such as rockyou.txt.

Honesty rule (manual section 9.2): only weak test passwords are expected
to fall in a short time limit. The report says so plainly rather than
pretending to crack strong hashes.
"""
from __future__ import annotations

import json
import os

from runner import run, tool_available
from db import add_finding


def _identify_raw(hash_value: str) -> dict:
    """Return name-that-hash's result dict for one hash.

    Prefers the Python module API (no PATH dependency); falls back to the
    `nth` CLI if the module isn't importable for some reason.
    """
    try:
        from name_that_hash import runner as nth_runner  # lazy import
        js = nth_runner.api_return_hashes_as_json([hash_value])
        return json.loads(js) if isinstance(js, str) else js
    except Exception:
        r = run(["nth", "-t", hash_value, "-g"], 60)
        if r.ok:
            try:
                return json.loads(r.stdout)
            except json.JSONDecodeError:
                return {}
        return {}


def identify(hash_value: str, timeout: int, con, sid) -> list[dict]:
    """Record likely hash types for one hash; return the candidate dicts.

    Each candidate has at least: name, hashcat (mode number), john (format).
    """
    data = _identify_raw(hash_value)
    if not data:
        add_finding(con, sid, "name-that-hash", "", "", "hash id skipped",
                    "info", "name-that-hash unavailable or no match")
        return []
    candidates: list[dict] = []
    for _hash, cands in data.items():
        for c in cands:
            nm = c.get("name")
            if nm:
                candidates.append(c)
                add_finding(con, sid, "name-that-hash", "", "",
                            f"possible type: {nm}", "info",
                            f"hashcat_mode={c.get('hashcat')} "
                            f"john={c.get('john')}")
    return candidates


def crack_hashcat(hash_file: str, mode: str, wordlist: str,
                  timeout: int, con, sid) -> bool:
    """Dictionary attack with hashcat. mode is the -m number for the type."""
    if not os.path.exists(hash_file):
        add_finding(con, sid, "hashcat", "", "", "hashcat skipped",
                    "info", f"hash file not found: {hash_file}")
        return False
    if not os.path.exists(wordlist):
        add_finding(con, sid, "hashcat", "", "", "hashcat skipped",
                    "info", f"wordlist not found: {wordlist}")
        return False
    r = run(["hashcat", "-m", str(mode), "-a", "0", hash_file, wordlist,
             "--potfile-disable", "--quiet"], timeout)
    if not r.ok:
        add_finding(con, sid, "hashcat", "", "", "hashcat: no crack",
                    "info", r.reason or "no password recovered in limit")
        return False
    # hashcat --show style output is hash:password per line
    recovered = False
    for line in r.stdout.splitlines():
        if ":" in line:
            recovered = True
            add_finding(con, sid, "hashcat", "", "", "password recovered",
                        "high", line.strip())
    return recovered


def crack_john(hash_file: str, fmt: str, wordlist: str,
               timeout: int, con, sid) -> bool:
    """Backup cracker: John the Ripper."""
    if not os.path.exists(hash_file) or not os.path.exists(wordlist):
        add_finding(con, sid, "john", "", "", "john skipped",
                    "info", "hash file or wordlist missing")
        return False
    cmd = ["john", f"--wordlist={wordlist}", hash_file]
    if fmt:
        cmd.insert(1, f"--format={fmt}")
    r = run(cmd, timeout)
    show = run(["john", "--show", hash_file], timeout)
    recovered = False
    for line in show.stdout.splitlines():
        if ":" in line and not line.startswith("0 password"):
            recovered = True
            add_finding(con, sid, "john", "", "", "password recovered",
                        "high", line.strip())
    if not recovered:
        add_finding(con, sid, "john", "", "", "john: no crack", "info",
                    "no password recovered in limit")
    return recovered


def run_all(hash_file: str, cfg: dict, con, sid,
            hashcat_mode: str | None = None, john_format: str | None = None,
            crack: bool = True):
    """Identify every hash in the file, then (optionally) recover them.

    crack=False stops after identification (fast, no cracking).
    If hashcat_mode / john_format are not given, they are taken from the
    top candidate that name-that-hash reports for the first hash.
    """
    timeouts = cfg.get("timeouts_seconds", {}) or {}
    t = timeouts.get("default", 300)
    wl = (cfg.get("wordlists", {}) or {}).get("passwords", "")

    if not os.path.exists(hash_file):
        add_finding(con, sid, "credential", "", "", "no hash file",
                    "info", f"not found: {hash_file}")
        return False

    first_candidates: list[dict] = []
    for line in open(hash_file):
        h = line.strip()
        if h:
            cands = identify(h, t, con, sid)
            if cands and not first_candidates:
                first_candidates = cands

    # Auto-pick crack parameters from the top candidate if not supplied.
    if first_candidates:
        top = first_candidates[0]
        if hashcat_mode is None and top.get("hashcat") is not None:
            hashcat_mode = str(top["hashcat"])
        if john_format is None and top.get("john"):
            john_format = str(top["john"])
    hashcat_mode = hashcat_mode if hashcat_mode is not None else "0"
    john_format = john_format if john_format else "raw-md5"

    if not crack:
        return True

    if tool_available("hashcat"):
        crack_hashcat(hash_file, hashcat_mode, wl, t, con, sid)
    elif tool_available("john"):
        crack_john(hash_file, john_format, wl, t, con, sid)
    else:
        add_finding(con, sid, "credential", "", "", "no cracker installed",
                    "info", "install hashcat or john to attempt recovery")
    return True
