"""report.py - build the report files and the AI summary.

After the modules run, this reads all findings for the session from the
database, writes them to files (JSON + Markdown + HTML), and asks an LLM
for a short written summary. The raw findings ALWAYS stay in the report,
next to the AI summary, so a reader can check the AI.

LLM order: Groq (main) -> Gemini (backup) -> rule-based fallback. If no
key is set or every call fails, the rule-based summary is written and the
program still finishes. The system prompt fixes the job to summarising and
defensive remediation only - no exploitation steps.
"""
from __future__ import annotations

import datetime
import html
import json
import os

import db as db_module

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")

SYSTEM_PROMPT = (
    "You are a security report assistant. Summarise the findings, sort "
    "issues by risk, and give short defensive remediation notes. Do not "
    "give exploitation or attack steps."
)

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ---- the AI summary, with graceful fallback ---------------------------

def _findings_to_prompt(findings: list[dict], target: str,
                        max_chars: int = 9000) -> str:
    """Build a COMPACT prompt for the LLM.

    Free LLM tiers cap tokens-per-minute (Groq's free tier is 8000 TPM),
    so sending every finding of a big scan overflows the request. We send:
    a severity breakdown, then deduplicated detail lines for the findings
    that matter (critical->high->medium->low), skipping info-level noise
    except as a count. The full raw findings still live in the report
    files, so nothing is lost. Output is capped at max_chars.
    """
    by_sev: dict[str, int] = {}
    for f in findings:
        s = (f.get("severity") or "info").lower()
        by_sev[s] = by_sev.get(s, 0) + 1

    header = [
        f"Target: {target}",
        f"Total findings: {len(findings)}",
        "Severity breakdown: " + ", ".join(
            f"{k}={by_sev[k]}" for k in sorted(by_sev, key=lambda x: _SEV_ORDER.get(x, 9))
        ),
        "",
        "Notable findings (deduplicated, most severe first):",
    ]

    # Deduplicate by (severity, tool, name); keep a count and one detail.
    seen: dict[tuple, dict] = {}
    for f in findings:
        sev = (f.get("severity") or "info").lower()
        if sev == "info":
            continue  # summarised in the breakdown only
        key = (sev, f.get("tool", ""), f.get("name", ""))
        if key not in seen:
            seen[key] = {"sev": sev, "tool": f.get("tool", ""),
                         "name": f.get("name", ""),
                         "detail": (f.get("detail") or "")[:100], "count": 0}
        seen[key]["count"] += 1

    ordered = sorted(seen.values(),
                     key=lambda d: _SEV_ORDER.get(d["sev"], 9))

    lines = list(header)
    for d in ordered:
        suffix = f" (x{d['count']})" if d["count"] > 1 else ""
        line = (f"- [{d['sev']}] {d['tool']}: {d['name']}{suffix}"
                + (f" | {d['detail']}" if d["detail"] else ""))
        # stop before we blow the budget
        if sum(len(x) + 1 for x in lines) + len(line) > max_chars:
            lines.append("- ... (remaining findings omitted from the prompt; "
                         "see the full report)")
            break
        lines.append(line)

    if not ordered:
        lines.append("- (no findings above info severity)")
    return "\n".join(lines)


# Each tool belongs to one of the toolkit's three assessment areas. The
# report uses this to choose remediation advice and section headings by
# WHAT the finding is about, not merely by its severity.
_CATEGORY = {
    "nmap": "recon", "nuclei": "recon", "httpx": "recon",
    "subfinder": "recon", "dnsx": "recon", "ffuf": "recon",
    "hashcat": "credential", "john": "credential",
    "name-that-hash": "credential", "credential": "credential",
    "exiftool": "stego", "binwalk": "stego", "binwalk3": "stego",
    "zsteg": "stego", "steghide": "stego", "stegseek": "stego",
    "stego": "stego",
}

_CATEGORY_LABEL = {
    "recon": "Reconnaissance",
    "credential": "Credential recovery",
    "stego": "Steganography",
    "general": "Other",
}

# Order sections consistently, regardless of which findings exist.
_CATEGORY_ORDER = ("recon", "credential", "stego", "general")


def _category(tool: str) -> str:
    return _CATEGORY.get((tool or "").lower(), "general")


# Remediation is chosen by category: a hidden-file finding should never be
# told to "patch the service", and a cracked hash should never be told to
# "close a port". Each line is phrased as a defensive action.
_REMEDIATION_BY_CATEGORY = {
    "recon": "Patch or update the exposed services, and close any ports that "
             "do not need to be reachable from where the scan ran.",
    "credential": "Enforce strong, unique passwords and a slow password hash "
                  "(bcrypt or argon2); a secret recovered from a wordlist was "
                  "weak enough for a dictionary attack.",
    "stego": "Treat the inspected file as carrying hidden or sensitive data: "
             "do not trust or redistribute it, strip metadata before sharing, "
             "and review how it entered your environment.",
    "general": "Review the findings below, starting with the highest severity.",
}


# Why each tool is run - the security-research motive a reader should take
# away even when a finding's exact name is not in the specific map below.
_TOOL_PURPOSE = {
    "nmap": "nmap maps a host's open ports and the service behind each one. "
            "Open ports are an attacker's first foothold, so knowing exactly "
            "what is reachable is the starting point of any assessment.",
    "nuclei": "nuclei runs a large library of community checks for known "
              "CVEs, misconfigurations and exposures, so public, already-known "
              "weaknesses are caught quickly.",
    "httpx": "httpx confirms which hosts are actually serving web content, so "
             "later testing focuses on live targets instead of dead names.",
    "subfinder": "subfinder enumerates subdomains. Forgotten or staging "
                 "subdomains often run older, less-guarded services and widen "
                 "the real attack surface.",
    "dnsx": "dnsx resolves discovered names to IP addresses, turning a list of "
            "hostnames into confirmed, scannable targets.",
    "ffuf": "ffuf brute-forces web paths to find admin panels, backups and "
            "endpoints that are not linked from the site - common sources of "
            "accidental exposure.",
    "name-that-hash": "name-that-hash identifies a hash's algorithm. The type "
                      "decides which cracking mode can test the password, so "
                      "it is the first step of any credential audit.",
    "hashcat": "hashcat tests password hashes against a wordlist to measure "
               "how guessable they are, so weak credentials are found and "
               "replaced before an attacker finds them.",
    "john": "John the Ripper tests password hashes against a wordlist to "
            "measure how guessable they are, so weak credentials are found "
            "and replaced before an attacker finds them.",
    "exiftool": "exiftool reads a file's embedded metadata, which can leak "
                "camera, software, timestamps, author or GPS location that "
                "the sender never meant to share.",
    "binwalk": "binwalk scans a file for other files hidden inside it. "
               "Embedded archives or executables are a classic way to smuggle "
               "data past a casual look.",
    "binwalk3": "binwalk scans a file for other files hidden inside it. "
                "Embedded archives or executables are a classic way to smuggle "
                "data past a casual look.",
    "zsteg": "zsteg inspects the low bits of PNG and BMP images, where "
             "steganography tools commonly hide a payload.",
    "steghide": "steghide hides and extracts data inside images and audio. "
                "Running it checks whether a file is secretly carrying a "
                "payload.",
    "stegseek": "stegseek brute-forces a steghide passphrase from a wordlist, "
                "showing how easily hidden data could be uncovered if the "
                "passphrase is weak.",
}


# Plain-language explanation for a specific finding: what it is, why it
# matters, and what to do. Matched first by the start of the finding name
# (names like "open port: http" vary), then falling back to the tool's
# purpose above, so every finding the toolkit can emit gets an explanation.
_EXPLAIN_PREFIX = [
    ("open port:",
     "A network service is reachable on this port. Each open port is a way in, "
     "so confirm the service is needed, patched and firewalled. Port scanning "
     "exists to map exactly what a host exposes."),
    ("path found:",
     "A web path responded that may not be linked anywhere public, such as an "
     "admin page or a backup. Review it and remove or protect anything that "
     "should not be reachable. Content discovery finds these hidden endpoints."),
    ("live web host",
     "A reachable web service was confirmed here. Live hosts are the real "
     "targets of web testing, which is why they are mapped before anything "
     "deeper is attempted."),
    ("subdomain found",
     "A subdomain of the target was discovered. Lesser-known subdomains often "
     "run older, weaker services, so they are enumerated to reveal the full "
     "attack surface."),
    ("resolved",
     "A hostname was resolved to an IP address, confirming it is live and "
     "pointing somewhere real so it can be scanned."),
    ("most likely type:",
     "The hash's algorithm was identified. Knowing the type is the first step "
     "of a credential audit: it decides which cracking mode can test whether "
     "the password is weak."),
    ("weak password",
     "The password hash was cracked using a common wordlist, which means the "
     "password was weak and guessable. Enforce strong, unique passwords and a "
     "slow hash. Cracking exists to find weak credentials before an attacker "
     "does."),
    ("weak passphrase",
     "The file's hidden data was unlocked with a passphrase guessed from a "
     "wordlist, so the passphrase was weak. Use a long, random passphrase. "
     "This check shows how easily hidden data could be uncovered."),
    ("metadata extracted",
     "The file's embedded metadata was read. It can reveal camera, software, "
     "timestamps, author or GPS location. Strip metadata before sharing files "
     "publicly."),
    ("embedded data",
     "Another file appears to be hidden inside this one. Extract and inspect "
     "it, and treat the carrier file as untrusted until you know what it "
     "holds."),
    ("extracted with password",
     "Hidden data was recovered from the file using a known password, "
     "confirming it carries a steghide payload. This verifies the file is a "
     "steganography carrier."),
    ("possible hidden data",
     "Low-bit analysis found patterns that may be hidden data in the image. "
     "Review the extracted bytes to confirm whether a payload is present."),
]


def _explain(name: str, tool: str = "") -> str:
    """Plain-language explanation for a finding, for a non-expert reader."""
    n = (name or "").lower()
    for key, text in _EXPLAIN_PREFIX:
        if n.startswith(key):
            return text
    # No specific match (e.g. a nuclei vuln name, or a "no data"/"skipped"
    # row) - explain why the tool is run so the motive is still clear.
    return _TOOL_PURPOSE.get((tool or "").lower(), "")


def _rule_based_summary(findings: list[dict]) -> str:
    """Deterministic, clean Markdown summary used when no LLM is available.

    Findings are deduplicated by (severity, tool, name) with a count, so a
    repeated finding shows once as e.g. "FTP credential weakness (x8)"
    instead of being listed eight times. Output is valid Markdown so it
    renders as headings and bullet lists, not a wall of text.
    """
    by_sev = _counts(findings)
    total = len(findings)
    order = ("critical", "high", "medium", "low", "info")
    breakdown = ", ".join(f"{k}: {by_sev[k]}" for k in order if by_sev.get(k))

    groups = _group(findings)
    priorities = [g for g in groups if g["severity"] in ("critical", "high")]
    notable = [g for g in groups if g["severity"] in ("medium", "low")]

    lines = [f"**{total} findings** — {breakdown or 'none'}.", ""]

    if priorities:
        lines.append("**Priorities — remediate first:**")
        lines.append("")
        for g in priorities[:15]:
            cnt = f" ×{g['count']}" if g["count"] > 1 else ""
            loc = ", ".join(sorted(g["locations"]))
            where = f" on {loc}" if loc else ""
            lines.append(f"- **{g['severity'].upper()}** — {g['name']}{cnt} "
                         f"({g['tool']}{where})")
        if len(priorities) > 15:
            lines.append(f"- …and {len(priorities) - 15} more high/critical "
                         "items (see the findings table).")
        lines.append("")
    else:
        lines.append("No high or critical issues were recorded.")

    if notable:
        kinds = ", ".join(dict.fromkeys(g["name"] for g in notable[:6]))
        lines += ["", f"**Also noted (medium/low):** {kinds}"
                  + (" …" if len(notable) > 6 else "") + "."]

    # Remediation covers every category present among the actionable
    # findings (not just high/critical), chosen by WHAT the finding is -
    # so a weak password or a hidden-file finding still gets fitting advice.
    actionable = priorities + notable
    if actionable:
        cats = dict.fromkeys(_category(g["tool"]) for g in actionable)
        tips = [_REMEDIATION_BY_CATEGORY[c] for c in cats]
        lines += ["", "**Remediation:** " + " ".join(tips)]

    return "\n".join(lines)


def _ai_groq(prompt: str, model: str) -> str:
    from groq import Groq  # imported lazily so a missing SDK isn't fatal
    client = Groq(api_key=os.environ["GROQ_API_KEY"])
    resp = client.chat.completions.create(
        model=model,
        messages=[{"role": "system", "content": SYSTEM_PROMPT},
                  {"role": "user", "content": prompt}],
        max_completion_tokens=2000,  # keep input+output within free TPM caps
    )
    return resp.choices[0].message.content


def _ai_gemini(prompt: str, model: str) -> str:
    from google import genai  # lazy import
    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
    resp = client.models.generate_content(
        model=model,
        contents=f"{SYSTEM_PROMPT}\n\n{prompt}",
    )
    return resp.text


def ai_summary(findings: list[dict], target: str, cfg: dict) -> tuple[str, str]:
    """Return (summary_text, source). source is groq | gemini | rule-based."""
    llm = cfg.get("llm", {}) or {}
    cap = int(llm.get("max_calls_per_session", 1))
    if cap < 1:
        return _rule_based_summary(findings), "rule-based"

    prompt = _findings_to_prompt(findings, target)
    provider = (llm.get("provider") or "groq").lower()

    # Build an ordered attempt list: chosen provider first, other as backup.
    attempts = []
    if provider == "gemini":
        attempts = [("gemini", _ai_gemini, llm.get("gemini_model", "")),
                    ("groq", _ai_groq, llm.get("groq_model", ""))]
    else:
        attempts = [("groq", _ai_groq, llm.get("groq_model", "")),
                    ("gemini", _ai_gemini, llm.get("gemini_model", ""))]

    calls = 0
    api_err = ""  # a real API/network/quota failure (not a missing key)
    for name, fn, model in attempts:
        key = "GROQ_API_KEY" if name == "groq" else "GEMINI_API_KEY"
        if not os.environ.get(key) or not model:
            continue  # no key configured is expected, not an error to show
        if calls >= cap:
            break
        calls += 1
        try:
            return fn(prompt, model), name
        except Exception as e:  # any SDK/network/quota error -> try backup
            api_err = str(e).splitlines()[0][:160]
            continue

    text = _rule_based_summary(findings)
    # Only note a problem when an AI call was actually attempted and failed.
    if api_err:
        text = (f"_AI summary unavailable ({api_err}); showing a rule-based "
                f"summary._\n\n") + text
    return text, "rule-based"


# ---- writing the files ------------------------------------------------

def _sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings,
                  key=lambda f: _SEV_ORDER.get((f.get("severity") or "info").lower(), 9))


def _clean_detail(text: str) -> str:
    """Make a detail string human-readable: drop raw JSON braces/quotes."""
    text = (text or "").strip()
    if text.startswith("{") or text.startswith("["):
        # older JSON-style detail -> keep it short and unbraced
        text = text.strip("{}[]").replace('"', "").replace(",", ", ")
    return text[:400]


def _group(findings: list[dict]) -> list[dict]:
    """Deduplicate findings by (severity, tool, name, detail), counting
    repeats and collecting the hosts/ports they hit. The detail is part of
    the key so findings that share a name but carry distinct content - such
    as several recovered passwords or several resolved hosts - stay as
    separate rows instead of collapsing into one. Sorted most-severe first.
    """
    groups: dict[tuple, dict] = {}
    for f in findings:
        sev = (f.get("severity") or "info").lower()
        detail = _clean_detail(f.get("detail", ""))
        key = (sev, f.get("tool", ""), f.get("name", ""), detail)
        g = groups.setdefault(key, {
            "severity": sev, "tool": f.get("tool", ""),
            "name": f.get("name", ""), "detail": detail,
            "count": 0, "locations": set()})
        g["count"] += 1
        loc = f.get("host", "")
        if f.get("port"):
            loc = f"{loc}:{f.get('port')}" if loc else str(f.get("port"))
        if loc:
            g["locations"].add(loc)
    out = list(groups.values())
    out.sort(key=lambda d: _SEV_ORDER.get(d["severity"], 9))
    return out


def _counts(findings: list[dict]) -> dict[str, int]:
    by: dict[str, int] = {}
    for f in findings:
        s = (f.get("severity") or "info").lower()
        by[s] = by.get(s, 0) + 1
    return by


def _markdown(session: dict, findings: list[dict], summary: str, src: str) -> str:
    by = _counts(findings)
    groups = _group(findings)
    actionable = [g for g in groups if g["severity"] != "info"]
    info = [g for g in groups if g["severity"] == "info"]

    out = [
        "# Security Assessment Report",
        "",
        f"**Target:** {session.get('target','')}  |  "
        f"**Generated:** {datetime.datetime.now().isoformat(timespec='seconds')}",
        "",
        "**Findings:** " + ", ".join(
            f"{k}={by[k]}" for k in sorted(by, key=lambda x: _SEV_ORDER.get(x, 9))),
        "",
        "## Summary & remediation",
        "",
        summary,
        "",
        "## Key findings",
        "",
    ]

    def _md_cell(text: str) -> str:
        return (text or "").replace("|", "\\|").replace("\n", " ")

    if actionable:
        # One table per assessment area, so the report reads as sections.
        for cat in _CATEGORY_ORDER:
            rows = [g for g in actionable if _category(g["tool"]) == cat]
            if not rows:
                continue
            out += [f"### {_CATEGORY_LABEL[cat]}", "",
                    "| Severity | Finding | Tool | Where | Detail | What it means |",
                    "|---|---|---|---|---|---|"]
            for g in rows:
                loc = ", ".join(sorted(g["locations"]))[:40]
                cnt = f" (x{g['count']})" if g["count"] > 1 else ""
                name = _md_cell(g["name"] + cnt)
                detail = _md_cell(g["detail"])
                means = _md_cell(_explain(g["name"], g["tool"]))
                out.append(f"| {g['severity']} | {name} | {g['tool']} | "
                           f"{loc} | {detail} | {means} |")
            out.append("")
    else:
        out += ["No issues above info severity were recorded.", ""]

    if info:
        out += [f"## Informational ({sum(g['count'] for g in info)})", ""]
        for g in info:
            cnt = f" (x{g['count']})" if g["count"] > 1 else ""
            loc = ", ".join(sorted(g["locations"]))[:40]
            where = f" — {loc}" if loc else ""
            detail = _md_cell(g["detail"])
            extra = f" — {detail}" if detail else ""
            out.append(f"- **{g['name']}{cnt}** ({g['tool']}){where}{extra}")
    out.append("")
    return "\n".join(out)


def _render_summary_html(summary: str) -> str:
    """Render the (markdown) AI/rule-based summary to HTML if possible."""
    try:
        import markdown as _md
        return _md.markdown(summary, extensions=["tables", "sane_lists"])
    except Exception:
        return "<pre>" + html.escape(summary) + "</pre>"


_SEV_CLASS = {"critical": "crit", "high": "high", "medium": "med",
              "low": "low", "info": "info"}


def _badge(sev: str) -> str:
    cls = _SEV_CLASS.get(sev, "info")
    return f'<span class="badge {cls}">{html.escape(sev)}</span>'


def _html(session: dict, findings: list[dict], summary: str, src: str) -> str:
    by = _counts(findings)
    groups = _group(findings)
    actionable = [g for g in groups if g["severity"] != "info"]
    info = [g for g in groups if g["severity"] == "info"]

    chips = " ".join(
        f'<span class="chip {_SEV_CLASS.get(k,"info")}">{k}: {by[k]}</span>'
        for k in sorted(by, key=lambda x: _SEV_ORDER.get(x, 9)))

    def _rows(gs):
        r = []
        for g in gs:
            loc = ", ".join(sorted(g["locations"]))[:60]
            cnt = f' <span class="count">x{g["count"]}</span>' if g["count"] > 1 else ""
            r.append(
                "<tr>"
                f"<td>{_badge(g['severity'])}</td>"
                f"<td class='name'>{html.escape(g['name'])}{cnt}</td>"
                f"<td class='tool'>{html.escape(g['tool'])}</td>"
                f"<td class='loc'>{html.escape(loc)}</td>"
                f"<td class='detail'>{html.escape(g['detail'])}</td>"
                f"<td class='explain'>{html.escape(_explain(g['name'], g['tool']))}</td>"
                "</tr>")
        return "".join(r)

    def _section(cat, rows):
        head = ("<thead><tr><th>Severity</th><th>Finding</th><th>Tool</th>"
                "<th>Where</th><th>Detail</th><th>What it means</th></tr></thead>")
        return (f"<h3 class='cat'>{html.escape(_CATEGORY_LABEL[cat])} "
                f"<span class='catn'>({sum(g['count'] for g in rows)})</span></h3>"
                f"<table>{head}<tbody>{_rows(rows)}</tbody></table>")

    # Group the actionable findings into one table per assessment area.
    if actionable:
        sections = []
        for cat in _CATEGORY_ORDER:
            rows = [g for g in actionable if _category(g["tool"]) == cat]
            if rows:
                sections.append(_section(cat, rows))
        actionable_html = "".join(sections)
    else:
        actionable_html = "<p class='none'>No issues above info severity.</p>"

    info_block = ""
    if info:
        info_rows = "".join(
            f"<li><b>{html.escape(g['name'])}</b>"
            + (f" <span class='count'>x{g['count']}</span>" if g["count"] > 1 else "")
            + f" <span class='tool'>({html.escape(g['tool'])})</span>"
            + (f" <span class='loc'>— {html.escape(', '.join(sorted(g['locations']))[:60])}</span>"
               if g["locations"] else "")
            + (f"<br><span class='detail'>{html.escape(g['detail'])}</span>"
               if g["detail"] else "")
            + "</li>"
            for g in info)
        info_block = (
            f"<details><summary>Informational findings "
            f"({sum(g['count'] for g in info)})</summary>"
            f"<ul class='info-list'>{info_rows}</ul></details>")

    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Security Assessment Report</title>
<style>
 :root{{--crit:#b00020;--high:#d93025;--med:#f29900;--low:#1a73e8;--info:#5f6368}}
 *{{box-sizing:border-box}}
 body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:0;
   background:#f7f8fa;color:#202124;line-height:1.5}}
 .wrap{{max-width:60rem;margin:0 auto;padding:2rem 1.5rem}}
 h1{{font-size:1.5rem;margin:0 0 .25rem}}
 .meta{{color:#5f6368;font-size:.9rem;margin-bottom:1rem}}
 .chips{{margin:1rem 0}}
 .chip{{display:inline-block;padding:.15rem .6rem;border-radius:1rem;color:#fff;
   font-size:.8rem;margin-right:.4rem;font-weight:600}}
 .badge{{display:inline-block;padding:.1rem .5rem;border-radius:.3rem;color:#fff;
   font-size:.75rem;font-weight:700;text-transform:uppercase}}
 .crit,.badge.crit,.chip.crit{{background:var(--crit)}}
 .high,.badge.high,.chip.high{{background:var(--high)}}
 .med,.badge.med,.chip.med{{background:var(--med)}}
 .low,.badge.low,.chip.low{{background:var(--low)}}
 .info,.badge.info,.chip.info{{background:var(--info)}}
 .card{{background:#fff;border:1px solid #e3e6ea;border-radius:.6rem;
   padding:1.25rem;margin:1rem 0;box-shadow:0 1px 2px rgba(0,0,0,.04)}}
 h2{{font-size:1.1rem;margin:0 0 .75rem}}
 table{{border-collapse:collapse;width:100%;font-size:.88rem}}
 th{{text-align:left;color:#5f6368;font-weight:600;border-bottom:2px solid #e3e6ea;
   padding:.5rem .6rem}}
 td{{border-bottom:1px solid #eef0f2;padding:.5rem .6rem;vertical-align:top}}
 td.name{{font-weight:600}} td.tool,td.loc,td.detail{{color:#5f6368}}
 td.detail{{font-family:ui-monospace,monospace;font-size:.8rem;word-break:break-word;max-width:16rem}}
 td.explain{{color:#3c4043;font-size:.82rem;max-width:20rem}}
 h3.cat{{font-size:.95rem;margin:1.25rem 0 .4rem;color:#202124;
   border-left:3px solid #1a73e8;padding-left:.5rem}}
 h3.cat:first-child{{margin-top:0}}
 .catn{{color:#5f6368;font-weight:400;font-size:.8rem}}
 .count{{color:#b00020;font-weight:700;font-size:.8rem}}
 .summary table{{margin:.5rem 0}} .summary th{{border-bottom:2px solid #e3e6ea}}
 .summary h1,.summary h2,.summary h3{{font-size:1rem;margin:.6rem 0 .3rem}}
 details{{margin-top:.5rem}} summary{{cursor:pointer;color:#1a73e8;font-weight:600}}
 .info-list{{columns:2;font-size:.85rem;color:#5f6368;margin:.5rem 0}}
 .none{{color:#188038;font-weight:600}}
 .src{{font-size:.75rem;color:#5f6368}}
</style></head><body><div class="wrap">
<h1>Security Assessment Report</h1>
<div class="meta">Target <b>{html.escape(session.get('target',''))}</b>
 &middot; {html.escape(session.get('started',''))}
 &middot; session {session.get('id','')}</div>
<div class="chips">{chips}</div>
<div class="card summary">
  <h2>Summary &amp; remediation <span class="src">(source: {html.escape(src)})</span></h2>
  {_render_summary_html(summary)}
</div>
<div class="card">
  <h2>Key findings</h2>
  {actionable_html}
  {info_block}
</div>
</div></body></html>"""


def build(con, session_id: int, cfg: dict, out_dir: str = DATA_DIR) -> dict:
    """Build all three report files for a session. Returns their paths."""
    os.makedirs(out_dir, exist_ok=True)
    session = db_module.get_session(con, session_id) or {"id": session_id,
                                                          "target": "", "started": ""}
    findings = db_module.get_findings(con, session_id)
    summary, src = ai_summary(findings, session.get("target", ""), cfg)

    base = f"report_session_{session_id}"
    json_path = os.path.join(out_dir, base + ".json")
    md_path = os.path.join(out_dir, base + ".md")
    html_path = os.path.join(out_dir, base + ".html")

    with open(json_path, "w") as f:
        json.dump({"session": session, "summary": summary,
                   "summary_source": src, "findings": findings},
                  f, indent=2)
    with open(md_path, "w") as f:
        f.write(_markdown(session, findings, summary, src))
    with open(html_path, "w") as f:
        f.write(_html(session, findings, summary, src))

    return {"json": json_path, "markdown": md_path, "html": html_path,
            "summary_source": src}
