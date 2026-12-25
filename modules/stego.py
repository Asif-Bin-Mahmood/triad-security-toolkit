"""modules/stego.py - Module 3: steganography inspection.

Inspects one image or audio file the user supplies, running four checks
in order:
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
import re

from runner import run, tool_available
from db import add_finding


# Magic-byte signatures, so a recovered binary payload is named by its type
# instead of being dumped as unreadable bytes into the report.
_MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"),
    (b"%PDF", "PDF document"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b", "gzip archive"),
    (b"\x7fELF", "ELF executable"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"BZh", "bzip2 archive"),
]


def _sniff_type(data: bytes) -> str:
    for sig, name in _MAGIC:
        if data.startswith(sig):
            return name
    return "binary data"


def _describe_recovered(out_path: str) -> str:
    """Describe the data extracted from a stego carrier, so the report shows
    WHAT was recovered: the text itself when it is printable, otherwise the
    detected file type and size. Never dumps raw binary into the report."""
    try:
        size = os.path.getsize(out_path)
        with open(out_path, "rb") as fh:
            data = fh.read(8192)
    except OSError:
        return "recovered hidden data (could not read it back)"
    if not data:
        return "recovered an empty payload (0 bytes)"
    # A known file signature settles it: name the file type, never dump bytes.
    kind = _sniff_type(data)
    if kind != "binary data":
        return f"recovered a {size}-byte hidden {kind} (saved to {out_path})"
    # Otherwise decide text vs binary from the raw bytes: real binary fails a
    # strict UTF-8 decode or is full of control characters.
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return f"recovered a {size}-byte hidden binary file (saved to {out_path})"
    nonprint = sum(1 for c in text if not (c.isprintable() or c in "\r\n\t"))
    if nonprint <= 0.10 * len(text):
        one_line = " ".join(text.split())
        if len(one_line) > 200:
            one_line = one_line[:200] + " ..."
        return f'recovered {size} bytes of hidden text: "{one_line}"'
    return f"recovered a {size}-byte hidden binary file (saved to {out_path})"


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
    # Pull the fields a reviewer actually cares about and store them as a
    # readable "key=value" list. A raw JSON dump of every tag pushed the
    # useful fields (camera, timestamps, GPS, author) past the report's
    # character cap, so they were cut off and the reader saw only noise.
    KEYS = ("Make", "Model", "DateTimeOriginal", "CreateDate", "ModifyDate",
            "GPSPosition", "GPSLatitude", "GPSLongitude", "Artist", "Author",
            "Creator", "Copyright", "Software", "Comment", "UserComment")
    picked = {k: meta[k] for k in KEYS if meta.get(k) not in ("", None)}
    if picked:
        # Location/author/comment fields are the privacy-sensitive ones.
        sev = "low" if any(s in k.lower() for k in picked
                           for s in ("gps", "author", "creator",
                                     "comment")) else "info"
        detail = "; ".join(f"{k}={picked[k]}" for k in list(picked)[:12])[:800]
    else:
        # Avoid dumping file-system noise (name, size, permissions) when the
        # file carries no camera, timestamp, GPS or author metadata.
        sev = "info"
        detail = ("no notable metadata (camera, timestamps, GPS or author) "
                  "present; only basic file information")
    add_finding(con, sid, "exiftool", path, "", "metadata extracted", sev,
                detail)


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
    # binwalk's signature table lists one offset per embedded file; its data
    # rows start with a decimal offset. Keep those rows as the detail and
    # drop the table header, so the report shows what was found, not noise.
    embedded = [l.strip() for l in r.stdout.splitlines()
                if l.strip() and l.strip()[0].isdigit()]
    if embedded:
        detail = f"{len(embedded)} embedded item(s): " + " | ".join(embedded)[:700]
    else:
        detail = "no embedded files or signatures detected"
    add_finding(con, sid, cmd, path, "",
                "embedded data" if embedded else "no embedded data",
                "low" if embedded else "info", detail)


def zsteg(path, timeout, con, sid):
    if not tool_available("zsteg"):
        add_finding(con, sid, "zsteg", path, "", "zsteg skipped",
                    "info", "zsteg not installed (PNG/BMP only)")
        return
    r = run(["zsteg", "-a", path], timeout)
    # zsteg -a probes many bit/channel orderings and prints a speculative
    # match for most of them, so treating every line as a hit flags clean
    # images. Keep only lines that recovered a readable ASCII string of a
    # reasonable length - that is what an actual hidden text payload looks
    # like. (zsteg's "file:" guesses are almost always noise, so binwalk
    # handles embedded files instead.)
    # zsteg -a probes dozens of bit/channel orderings and prints a match for
    # most of them, including speculative "repeated N times" style noise.
    # Score each recovered text by how many real letters it holds and keep
    # the strongest hit, so an actual hidden message is reported cleanly and
    # a clean image is not flagged.
    best = None  # (letter_count, line)
    for line in r.stdout.splitlines():
        m = re.search(r'\btext:\s*"(.+?)"\s*$', line.strip())
        if not m:
            continue
        value = m.group(1)
        total = len(value)
        letters = sum(c.isascii() and c.isalpha() for c in value)
        wordish = sum(c.isalnum() or c.isspace() for c in value)
        # Real hidden text reads like a natural-language message: mostly
        # letters/digits/spaces, with real word breaks (spaces). zsteg's false
        # positives on ordinary images are symbol-heavy noise or a letter
        # pattern repeated with no spaces - both are rejected, so a clean
        # image is not flagged. (A space-free payload would need a manual
        # zsteg run; the automated sweep favours no false alarms.)
        looks_real = (total >= 12 and letters >= 12
                      and wordish >= 0.9 * total and " " in value)
        if looks_real and (best is None or letters > best[0]):
            best = (letters, line.strip()[:200])
    hits = [best[1]] if best else []
    if hits:
        detail = hits[0]
    elif r.ok:
        detail = "no readable hidden data found in the image's low bits"
    else:
        # zsteg reads PNG/BMP only; on any other type it exits with an error.
        detail = "not analysed - zsteg supports PNG and BMP images only"
    add_finding(con, sid, "zsteg", path, "",
                "possible hidden data" if hits else "no hidden data",
                "low" if hits else "info", detail)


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
        # Read the recovered payload back from the output file so the report
        # shows what was actually hidden, not just steghide's status line.
        # Extracting with a password you already supplied only confirms a
        # payload exists, so this is low severity, not high.
        detail = (_describe_recovered(out) if ok
                  else (r.reason or (r.stderr + r.stdout))[:500])
        add_finding(con, sid, "steghide", path, "",
                    "extracted with password" if ok else "steghide: no data",
                    "low" if ok else "info", detail)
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
        # A passphrase recovered from a wordlist means it was weak and
        # guessable - a genuine finding, so medium severity. Show both the
        # cracked passphrase and WHAT was recovered, so the report reveals the
        # hidden content, not just that something was found.
        m = re.search(r'Found passphrase:\s*"?([^"\n]*)"?', combined)
        passphrase = (m.group(1).strip() if m else "")
        if ok and os.path.exists(out):
            recovered = _describe_recovered(out)
            detail = (f'passphrase "{passphrase}" cracked - {recovered}'
                      if passphrase else recovered)
        else:
            detail = combined[:500] or r.reason
        add_finding(con, sid, "stegseek", path, "",
                    "weak passphrase - data recovered" if ok else "stegseek: no data",
                    "medium" if ok else "info", detail)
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
