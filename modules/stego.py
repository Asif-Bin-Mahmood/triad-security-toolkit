"""modules/stego.py - Module 3: steganography inspection.

Inspects one image or audio file the user supplies, running four checks
in order (manual section 10):
  1 exiftool  -> metadata (EXIF/GPS) as JSON
  2 binwalk   -> files hidden inside the file (extracts them)
  3 zsteg     -> hidden data in PNG/BMP low bits
  4 steghide/stegseek -> data hidden by steghide (JPEG/BMP/WAV/AU)

A tool finding nothing on a file type it does not support is EXPECTED,
not a bug: zsteg is PNG/BMP only, steghide is JPEG/BMP/WAV/AU only. Each
tool is pointed at the file regardless and its "nothing found" is recorded
as info.
"""
from __future__ import annotations

import json
import os

from runner import run, tool_available
from db import add_finding


def _binwalk_cmd() -> str | None:
    """Kali packages the Rust binwalk as binwalk3; elsewhere it's binwalk."""
    if tool_available("binwalk3"):
        return "binwalk3"
    if tool_available("binwalk"):
        return "binwalk"
    return None


def exif(path, timeout, con, sid):
    r = run(["exiftool", "-json", path], timeout)
    if not r.ok:
        add_finding(con, sid, "exiftool", path, "", "exiftool skipped",
                    "info", r.reason or r.stderr)
        return
    try:
        data = json.loads(r.stdout)
        meta = data[0] if isinstance(data, list) and data else {}
    except (json.JSONDecodeError, IndexError):
        meta = {}
    # Flag location/author metadata specifically; keep the rest as detail.
    interesting = {k: v for k, v in meta.items()
                   if any(s in k.lower() for s in
                          ("gps", "location", "author", "creator", "comment"))}
    sev = "low" if interesting else "info"
    add_finding(con, sid, "exiftool", path, "", "metadata extracted", sev,
                json.dumps(interesting or meta)[:1000])


def binwalk(path, timeout, con, sid):
    cmd = _binwalk_cmd()
    if cmd is None:
        add_finding(con, sid, "binwalk", path, "", "binwalk skipped",
                    "info", "binwalk/binwalk3 not installed")
        return
    r = run([cmd, "-e", path], timeout)
    if not r.ok:
        add_finding(con, sid, cmd, path, "", "binwalk: nothing/err",
                    "info", r.reason or r.stderr)
        return
    # Any "extracted" lines indicate embedded files.
    embedded = [l for l in r.stdout.splitlines()
                if l.strip() and l.strip()[0].isdigit()]
    sev = "low" if embedded else "info"
    add_finding(con, sid, cmd, path, "",
                "embedded data" if embedded else "no embedded data",
                sev, r.stdout[:1000])


def zsteg(path, timeout, con, sid):
    if not tool_available("zsteg"):
        add_finding(con, sid, "zsteg", path, "", "zsteg skipped",
                    "info", "zsteg not installed (PNG/BMP only)")
        return
    r = run(["zsteg", "-a", path], timeout)
    hits = [l for l in r.stdout.splitlines() if l.strip()]
    sev = "low" if hits else "info"
    add_finding(con, sid, "zsteg", path, "",
                "possible hidden data" if hits else "no hidden data",
                sev, r.stdout[:1000] if r.stdout else (r.reason or ""))


def steghide_check(path, timeout, con, sid, password: str | None = None,
                   wordlist: str | None = None):
    """Try steghide with a known password, else stegseek with a wordlist."""
    if password is not None and tool_available("steghide"):
        out = path + ".steghide.out"
        if os.path.exists(out):
            os.remove(out)
        r = run(["steghide", "extract", "-sf", path, "-p", password,
                 "-xf", out, "-f"], timeout)
        ok = os.path.exists(out) and os.path.getsize(out) >= 0 and r.ok
        add_finding(con, sid, "steghide", path, "",
                    "extracted with password" if ok else "steghide: no data",
                    "high" if ok else "info",
                    (r.reason or (r.stderr + r.stdout))[:500])
        return
    if wordlist and os.path.exists(wordlist) and tool_available("stegseek"):
        out = path + ".stegseek.out"
        if os.path.exists(out):
            os.remove(out)
        # -xf sets the output file; -f forces overwrite. Success is judged
        # by the "Found passphrase" line (in stdout OR stderr), not the exit
        # code, because stegseek's exit status is not a reliable signal.
        r = run(["stegseek", "-sf", path, "-wl", wordlist, "-xf", out, "-f"],
                timeout)
        combined = (r.stdout or "") + (r.stderr or "")
        ok = "Found passphrase" in combined or os.path.exists(out)
        add_finding(con, sid, "stegseek", path, "",
                    "passphrase/data found" if ok else "stegseek: no data",
                    "high" if ok else "info", combined[:500] or r.reason)
        return
    add_finding(con, sid, "steghide", path, "", "steghide/stegseek skipped",
                "info", "no password and no usable wordlist, or not installed")


STEGO_TOOLS = {
    "exiftool": "Read metadata (EXIF / GPS / author)",
    "binwalk":  "Find & extract files embedded in the file",
    "zsteg":    "Hidden data in PNG/BMP low bits",
    "steghide": "Data hidden by steghide (JPEG/BMP/WAV/AU)",
}


def run_single(tool: str, path: str, cfg: dict, con, sid,
               password: str | None = None) -> bool:
    """Run one steganography check by name."""
    timeouts = cfg.get("timeouts_seconds", {}) or {}
    t = timeouts.get("default", 300)
    wl = (cfg.get("wordlists", {}) or {}).get("passwords", "")
    if tool == "exiftool":
        exif(path, t, con, sid)
    elif tool == "binwalk":
        binwalk(path, t, con, sid)
    elif tool == "zsteg":
        zsteg(path, t, con, sid)
    elif tool == "steghide":
        steghide_check(path, t, con, sid, password=password, wordlist=wl)
    else:
        return False
    return True


def run_all(path: str, cfg: dict, con, sid,
            password: str | None = None):
    timeouts = cfg.get("timeouts_seconds", {}) or {}
    t = timeouts.get("default", 300)
    wl = (cfg.get("wordlists", {}) or {}).get("passwords", "")

    if not os.path.exists(path):
        add_finding(con, sid, "stego", path, "", "no input file",
                    "info", f"not found: {path}")
        return False

    exif(path, t, con, sid)
    binwalk(path, t, con, sid)
    zsteg(path, t, con, sid)
    steghide_check(path, t, con, sid, password=password, wordlist=wl)
    return True
