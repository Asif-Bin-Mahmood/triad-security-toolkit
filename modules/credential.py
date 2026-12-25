"""modules/credential.py - Module 2: hash identification + recovery.

Works ONLY on a hash file the user supplies. The recon module never calls
it. Two steps:
  1. Identify the hash type with Name-That-Hash (nth -g, JSON output).
  2. Attempt recovery inside a time limit: hashcat (main), John (backup),
     using a test wordlist such as rockyou.txt.

Honesty note: only weak test passwords are expected
to fall in a short time limit. The report says so plainly rather than
pretending to crack strong hashes.
"""
from __future__ import annotations

import json
import os
import tempfile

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
    # Name-That-Hash returns every algorithm a hash could be (often 20+).
    # We collect them all because the cracker still needs the top candidate's
    # mode, but we record only the single most likely type as a finding -
    # listing every guess would bury the report in noise.
    candidates: list[dict] = []
    for _hash, cands in data.items():
        for c in cands:
            if c.get("name"):
                candidates.append(c)
    if candidates:
        top = candidates[0]
        add_finding(con, sid, "name-that-hash", "", "",
                    f"most likely type: {top.get('name')}", "info",
                    f"hashcat_mode={top.get('hashcat')} "
                    f"john={top.get('john')}")
    return candidates


def _format_recovery(line: str) -> str:
    """Turn a cracker's "hash:plaintext" line into a readable detail string.

    Both hashcat (--show) and John (--show) print the recovered pair as
    hash:plaintext. The plaintext is everything after the LAST colon, so a
    password containing colons is preserved. The recovered password is put
    first so it stands out in the report.
    """
    raw = line.strip()
    if ":" in raw:
        hash_part, plaintext = raw.rsplit(":", 1)
        return f"recovered password: {plaintext}  |  hash: {hash_part}"
    return raw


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
    # --potfile-disable: ignore any cached cracks so results reflect this run.
    # --restore-disable: do not read or write a restore file, so one run never
    # interferes with another when several hash types are cracked in sequence.
    r = run(["hashcat", "-m", str(mode), "-a", "0", hash_file, wordlist,
             "--potfile-disable", "--restore-disable", "--quiet"], timeout)
    if not r.ok:
        add_finding(con, sid, "hashcat", "", "", "hashcat: no crack",
                    "info", r.reason or "no password recovered in limit")
        return False
    # hashcat --show style output is hash:password per line. A password that
    # falls to a wordlist is weak rather than a critical compromise, so this
    # is recorded as medium; the detail keeps the real hash:plaintext pair.
    recovered = False
    for line in r.stdout.splitlines():
        if ":" in line:
            recovered = True
            add_finding(con, sid, "hashcat", "", "",
                        "weak password - recovered from wordlist",
                        "medium", _format_recovery(line))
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
            add_finding(con, sid, "john", "", "",
                        "weak password - recovered from wordlist",
                        "medium", _format_recovery(line))
    if not recovered:
        add_finding(con, sid, "john", "", "", "john: no crack", "info",
                    "no password recovered in limit")
    return recovered


def run_all(hash_file: str, cfg: dict, con, sid,
            hashcat_mode: str | None = None, john_format: str | None = None,
            crack: bool = True):
    """Identify every hash in the file, then (optionally) recover them.

    Each hash is identified, and the hashes are grouped by the hashcat
    mode / John format of their most likely type. Every group is cracked
    with the right mode, so a file that mixes types (MD5, SHA-1, ...) is
    fully attempted rather than only its first type. crack=False stops
    after identification. An explicit hashcat_mode / john_format from the
    caller overrides detection and treats the whole file as one group.
    """
    timeouts = cfg.get("timeouts_seconds", {}) or {}
    t = timeouts.get("default", 300)
    wl = (cfg.get("wordlists", {}) or {}).get("passwords", "")

    if not os.path.exists(hash_file):
        add_finding(con, sid, "credential", "", "", "no hash file",
                    "info", f"not found: {hash_file}")
        return False

    hashes = [ln.strip() for ln in open(hash_file) if ln.strip()]

    # Group the hashes by (hashcat mode, john format) of their top candidate.
    groups: dict[tuple, list[str]] = {}
    for h in hashes:
        cands = identify(h, t, con, sid)
        top = cands[0] if cands else {}
        mode = str(top["hashcat"]) if top.get("hashcat") is not None else None
        fmt = str(top["john"]) if top.get("john") else None
        groups.setdefault((mode, fmt), []).append(h)

    if not crack:
        return True

    # Caller override: one group, whole file, with the given mode/format.
    if hashcat_mode is not None or john_format is not None:
        groups = {(hashcat_mode, john_format): hashes}

    if not (tool_available("hashcat") or tool_available("john")):
        add_finding(con, sid, "credential", "", "", "no cracker installed",
                    "info", "install hashcat or john to attempt recovery")
        return True

    single_group = len(groups) == 1
    for (mode, fmt), group_hashes in groups.items():
        # Fall back to MD5 (mode 0 / raw-md5) only when the type is unknown.
        gmode = mode if mode is not None else "0"
        gfmt = fmt if fmt else "raw-md5"
        # Crack each type from its own file. With a single group we reuse the
        # original file; otherwise we write a short-lived temp file per group.
        if single_group:
            group_file, tmp = hash_file, None
        else:
            fd, group_file = tempfile.mkstemp(prefix="triad_hashes_",
                                              suffix=".txt")
            with os.fdopen(fd, "w") as fh:
                fh.write("\n".join(group_hashes) + "\n")
            tmp = group_file
        try:
            if tool_available("hashcat"):
                crack_hashcat(group_file, gmode, wl, t, con, sid)
            else:
                crack_john(group_file, gfmt, wl, t, con, sid)
        finally:
            if tmp and os.path.exists(tmp):
                os.remove(tmp)
    return True
