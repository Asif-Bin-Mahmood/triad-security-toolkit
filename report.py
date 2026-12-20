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


def _rule_based_summary(findings: list[dict]) -> str:
    """Deterministic summary used when no LLM is available."""
    by_sev: dict[str, int] = {}
    for f in findings:
        s = (f.get("severity") or "info").lower()
        by_sev[s] = by_sev.get(s, 0) + 1
    highs = [f for f in findings
             if (f.get("severity") or "").lower() in ("high", "critical")]
    parts = [
        "[Rule-based summary - AI service not used]",
        f"Total findings: {len(findings)}.",
        "By severity: " + ", ".join(
            f"{k}={by_sev[k]}" for k in sorted(by_sev, key=lambda x: _SEV_ORDER.get(x, 9))
        ) + ".",
    ]
    if highs:
        parts.append("High/critical items:")
        for f in highs:
            parts.append(f"  - {f.get('tool','')}: {f.get('name','')} "
                         f"({f.get('host','')})")
    else:
        parts.append("No high or critical items recorded.")
    return "\n".join(parts)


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
    last_err = ""
    for name, fn, model in attempts:
        key = "GROQ_API_KEY" if name == "groq" else "GEMINI_API_KEY"
        if not os.environ.get(key) or not model:
            last_err = f"{name}: no API key or model configured"
            continue
        if calls >= cap:
            break
        calls += 1
        try:
            return fn(prompt, model), name
        except Exception as e:  # any SDK/network/quota error -> try backup
            last_err = f"{name}: {e}"
            continue

    text = _rule_based_summary(findings)
    if last_err:
        text = f"[AI summary unavailable: {last_err}]\n" + text
    return text, "rule-based"


# ---- writing the files ------------------------------------------------

def _sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings,
                  key=lambda f: _SEV_ORDER.get((f.get("severity") or "info").lower(), 9))


def _markdown(session: dict, findings: list[dict], summary: str, src: str) -> str:
    out = [
        f"# Security Assessment Report",
        "",
        f"- **Target:** {session.get('target','')}",
        f"- **Session:** {session.get('id','')}",
        f"- **Started:** {session.get('started','')}",
        f"- **Generated:** {datetime.datetime.now().isoformat(timespec='seconds')}",
        "",
        f"## Summary (source: {src})",
        "",
        summary,
        "",
        "## Findings",
        "",
        "| Severity | Tool | Host | Port | Finding | Detail |",
        "|---|---|---|---|---|---|",
    ]
    for f in _sort_findings(findings):
        detail = (f.get("detail") or "").replace("|", "\\|").replace("\n", " ")[:120]
        out.append(
            f"| {f.get('severity','')} | {f.get('tool','')} | "
            f"{f.get('host','')} | {f.get('port','')} | "
            f"{(f.get('name') or '').replace('|','\\|')} | {detail} |"
        )
    out.append("")
    return "\n".join(out)


def _html(session: dict, findings: list[dict], summary: str, src: str) -> str:
    rows = []
    for f in _sort_findings(findings):
        rows.append(
            "<tr>"
            f"<td>{html.escape(f.get('severity',''))}</td>"
            f"<td>{html.escape(f.get('tool',''))}</td>"
            f"<td>{html.escape(f.get('host',''))}</td>"
            f"<td>{html.escape(str(f.get('port','')))}</td>"
            f"<td>{html.escape(f.get('name',''))}</td>"
            f"<td>{html.escape((f.get('detail') or '')[:200])}</td>"
            "</tr>"
        )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Security Assessment Report</title>
<style>
 body{{font-family:system-ui,sans-serif;margin:2rem;max-width:60rem}}
 table{{border-collapse:collapse;width:100%}}
 th,td{{border:1px solid #ccc;padding:.4rem;text-align:left;font-size:.9rem}}
 pre{{background:#f5f5f5;padding:1rem;white-space:pre-wrap}}
</style></head><body>
<h1>Security Assessment Report</h1>
<p><b>Target:</b> {html.escape(session.get('target',''))} &middot;
   <b>Session:</b> {session.get('id','')} &middot;
   <b>Started:</b> {html.escape(session.get('started',''))}</p>
<h2>Summary <small>(source: {html.escape(src)})</small></h2>
<pre>{html.escape(summary)}</pre>
<h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Tool</th><th>Host</th>
<th>Port</th><th>Finding</th><th>Detail</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</body></html>"""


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
