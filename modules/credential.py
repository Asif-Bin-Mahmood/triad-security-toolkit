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


def identify(hash_value: str, timeout: int, con, sid) -> list[str]:
    """Return a list of likely hash-type names for one hash string."""
    r = run(["nth", "-t", hash_value, "-g"], timeout)
    if not r.ok:
        add_finding(con, sid, "name-that-hash", "", "", "hash id skipped",
                    "info", r.reason or r.stderr)
        return []
    names: list[str] = []
    try:
        data = json.loads(r.stdout)
        # nth greppable JSON maps the hash -> list of {name, hashcat, john...}
        for _hash, candidates in data.items():
            for c in candidates:
                nm = c.get("name")
                if nm:
                    names.append(nm)
                    add_finding(con, sid, "name-that-hash", "", "",
                                f"possible type: {nm}", "info",
                                f"hashcat_mode={c.get('hashcat')}")
    except (json.JSONDecodeError, AttributeError):
        add_finding(con, sid, "name-that-hash", "", "", "hash id (raw)",
                    "info", r.stdout[:500])
    return names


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
            hashcat_mode: str = "0", john_format: str = "raw-md5"):
    """Identify every hash in the file, then try to recover them."""
    timeouts = cfg.get("timeouts_seconds", {}) or {}
    t = timeouts.get("default", 300)
    wl = (cfg.get("wordlists", {}) or {}).get("passwords", "")

    if not os.path.exists(hash_file):
        add_finding(con, sid, "credential", "", "", "no hash file",
                    "info", f"not found: {hash_file}")
        return False

    for line in open(hash_file):
        h = line.strip()
        if h:
            identify(h, t, con, sid)

    if tool_available("hashcat"):
        crack_hashcat(hash_file, hashcat_mode, wl, t, con, sid)
    elif tool_available("john"):
        crack_john(hash_file, john_format, wl, t, con, sid)
    else:
        add_finding(con, sid, "credential", "", "", "no cracker installed",
                    "info", "install hashcat or john to attempt recovery")
    return True
