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


_REMEDIATION = {
    "critical": "Patch or take the affected service offline immediately; "
                "assume exposure and rotate any related credentials.",
    "high": "Prioritise patching and disable default/weak credentials on "
            "the affected services.",
    "medium": "Schedule remediation; harden configuration and restrict "
              "network exposure.",
    "low": "Review and address as part of routine maintenance.",
}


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
        # one remediation line per severity actually present
        tips = [_REMEDIATION[s] for s in ("critical", "high")
                if any(g["severity"] == s for g in priorities)]
        lines.append("**Remediation:** " + " ".join(tips))
    else:
        lines.append("No high or critical issues were recorded.")

    if notable:
        kinds = ", ".join(dict.fromkeys(g["name"] for g in notable[:6]))
        lines += ["", f"**Also noted (medium/low):** {kinds}"
                  + (" …" if len(notable) > 6 else "") + "."]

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
    return text[:160]


def _group(findings: list[dict]) -> list[dict]:
    """Deduplicate findings by (severity, tool, name), counting repeats and
    collecting the hosts/ports they hit. Sorted most-severe first."""
    groups: dict[tuple, dict] = {}
    for f in findings:
        sev = (f.get("severity") or "info").lower()
        key = (sev, f.get("tool", ""), f.get("name", ""))
        g = groups.setdefault(key, {
            "severity": sev, "tool": f.get("tool", ""),
            "name": f.get("name", ""), "detail": _clean_detail(f.get("detail", "")),
            "count": 0, "locations": set()})
        g["count"] += 1
        loc = f.get("host", "")
        if f.get("port"):
            loc = f"{loc}:{f.get('port')}" if loc else str(f.get("port"))
        if loc:
            g["locations"].add(loc)
        if not g["detail"]:
            g["detail"] = _clean_detail(f.get("detail", ""))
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
        "| Severity | Finding | Tool | Where | Detail |",
        "|---|---|---|---|---|",
    ]
    for g in actionable:
        loc = ", ".join(sorted(g["locations"]))[:40]
        cnt = f" (x{g['count']})" if g["count"] > 1 else ""
        name = (g["name"] + cnt).replace("|", "\\|")
        detail = g["detail"].replace("|", "\\|").replace("\n", " ")
        out.append(f"| {g['severity']} | {name} | {g['tool']} | {loc} | {detail} |")
    if not actionable:
        out.append("| info | No issues above info severity | | | |")
    if info:
        out += ["", f"## Informational ({sum(g['count'] for g in info)})", ""]
        for g in info:
            cnt = f" (x{g['count']})" if g["count"] > 1 else ""
            out.append(f"- {g['name']}{cnt} ({g['tool']})")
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
                "</tr>")
        return "".join(r)

    info_block = ""
    if info:
        info_rows = "".join(
            f"<li>{html.escape(g['name'])}"
            + (f" <span class='count'>x{g['count']}</span>" if g["count"] > 1 else "")
            + f" <span class='tool'>({html.escape(g['tool'])})</span></li>"
            for g in info)
        info_block = (
            f"<details><summary>Informational findings "
            f"({sum(g['count'] for g in info)})</summary>"
            f"<ul class='info-list'>{info_rows}</ul></details>")

    actionable_html = (f"<table><thead><tr><th>Severity</th><th>Finding</th>"
                       f"<th>Tool</th><th>Where</th><th>Detail</th></tr></thead>"
                       f"<tbody>{_rows(actionable)}</tbody></table>"
                       if actionable else
                       "<p class='none'>No issues above info severity.</p>")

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
 td.detail{{font-family:ui-monospace,monospace;font-size:.8rem;word-break:break-word}}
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
