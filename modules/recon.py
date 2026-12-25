"""modules/recon.py - Module 1: reconnaissance.

Pipeline:
  1 subfinder  -> subdomains           (domain targets only)
  2 dnsx       -> resolve names to IPs (domain targets only)
  3 httpx      -> live web hosts        (domain targets only)
  4 nmap       -> open ports/services   (always)
  5 ffuf       -> content discovery     (only if a web service is found)
  6 nuclei     -> known vulns           (always; covers many services)

The full assessment is service-aware: it classifies the target as an IP or
a domain, skips the domain-only tools on a bare IP, and only runs the web
content scanner (ffuf) when nmap actually finds an open web port. Tools
that don't apply or aren't installed are reported as a short note to the
user -- they are NOT written into the findings/report as noise.

Steps return a human-readable note string (empty = ran cleanly). The
orchestrator collects these notes so the interface can show them.
"""
from __future__ import annotations

import ipaddress
import json
import os
import xml.etree.ElementTree as ET

from runner import run, tool_available
from db import add_finding, get_findings

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")

# Ports/service names that indicate a web service worth running ffuf against.
WEB_PORTS = {"80", "443", "8080", "8443", "8000", "8008", "8180",
             "8888", "591", "3000", "5000", "8081", "9080"}


def _is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def target_type(target: str) -> str:
    """Classify a target as 'ip' or 'domain'."""
    return "ip" if _is_ip(target) else "domain"


def _first(row: dict, *keys: str, default: str = "") -> str:
    for k in keys:
        if k in row and row[k]:
            return str(row[k])
    return default


def _iter_jsonl(text: str):
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            continue


# ---- applicability ----------------------------------------------------

# Which target types each tool makes sense on.
TOOL_TARGETS = {
    "nmap":      {"ip", "domain"},
    "nuclei":    {"ip", "domain"},
    "ffuf":      {"ip", "domain"},
    "httpx":     {"ip", "domain"},
    "subfinder": {"domain"},
    "dnsx":      {"domain"},
}


def applicable(tool: str, target: str) -> tuple[bool, str]:
    """Can this tool run on this target type? Returns (ok, reason-if-not)."""
    types = TOOL_TARGETS.get(tool, {"ip", "domain"})
    ttype = target_type(target)
    if ttype in types:
        return True, ""
    if tool in ("subfinder", "dnsx"):
        return False, (f"{tool} needs a domain name, not an IP address "
                       f"({target}). Skipping it.")
    return False, f"{tool} does not apply to a {ttype} target. Skipping it."


# ---- individual steps (each returns a note string) --------------------

def subdomains(target, timeout, con, sid) -> tuple[list, str]:
    if not tool_available("subfinder"):
        return [], "subfinder not installed — skipped."
    r = run(["subfinder", "-d", target, "-silent", "-oJ"], timeout)
    if not r.ok:
        return [], f"subfinder could not run ({r.reason or 'error'})."
    hosts = []
    for row in _iter_jsonl(r.stdout):
        host = _first(row, "host", "input")
        if host:
            hosts.append(host)
            add_finding(con, sid, "subfinder", host, "",
                        "subdomain found", "info", "")
    return hosts, (f"subfinder: {len(hosts)} subdomain(s) found."
                   if hosts else "subfinder: no subdomains found.")


def resolve(hosts, timeout, con, sid) -> str:
    if not hosts:
        return ""
    if not tool_available("dnsx"):
        return "dnsx not installed — skipped."
    # dnsx reads the hostnames to resolve from standard input, so the
    # discovered hosts must be piped in; without this it resolves nothing.
    r = run(["dnsx", "-silent", "-a", "-resp", "-j"], timeout,
            input_text="\n".join(hosts) + "\n")
    if not r.ok and not r.stdout:
        return f"dnsx could not run ({r.reason or 'error'})."
    n = 0
    for row in _iter_jsonl(r.stdout):
        host = _first(row, "host", "name")
        ips = row.get("a") or []
        if isinstance(ips, str):
            ips = [ips]
        detail = "resolves to " + ", ".join(ips) if ips else ""
        add_finding(con, sid, "dnsx", host, "", "resolved", "info", detail)
        n += 1
    return f"dnsx: resolved {n} host(s)."


def web_probe(target, timeout, con, sid) -> str:
    if not tool_available("httpx"):
        return "httpx not installed — skipped."
    r = run(["httpx", "-silent", "-json", "-u", target], timeout)
    if not r.ok:
        return f"httpx could not run ({r.reason or 'error'})."
    n = 0
    for row in _iter_jsonl(r.stdout):
        url = _first(row, "url", "input", "host")
        status = _first(row, "status_code", "status-code")
        add_finding(con, sid, "httpx", url, "", f"live web host ({status})",
                    "info", "")
        n += 1
    return f"httpx: {n} live web host(s)." if n else "httpx: no live web host."


def nmap_scan(target, timeout, con, sid) -> str:
    if not tool_available("nmap"):
        return "nmap not installed — skipped."
    os.makedirs(DATA_DIR, exist_ok=True)
    safe = target.replace("/", "_").replace(":", "_")
    xml_path = os.path.join(DATA_DIR, f"nmap_{safe}.xml")
    r = run(["nmap", "-sV", "-oX", xml_path, target], timeout)
    if not r.ok and not os.path.exists(xml_path):
        return f"nmap could not run ({r.reason or 'error'})."
    n = parse_nmap(xml_path, con, sid)
    return f"nmap: {n} open port(s)." if n else "nmap: no open ports found."


def parse_nmap(xml_path, con, sid) -> int:
    """Parse an nmap -oX XML file into findings. Returns the port count."""
    if not os.path.exists(xml_path):
        return 0
    tree = ET.parse(xml_path)
    count = 0
    for host in tree.getroot().findall("host"):
        addr_el = host.find("address")
        addr = addr_el.get("addr") if addr_el is not None else ""
        for port in host.findall(".//port"):
            state_el = port.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            num = port.get("portid", "")
            svc = port.find("service")
            name = svc.get("name") if svc is not None else ""
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""
            detail = " ".join(x for x in (product, version) if x)
            add_finding(con, sid, "nmap", addr, num,
                        f"open port: {name}", "info", detail)
            count += 1
    return count


def has_web_service(con, sid) -> bool:
    """Did nmap find an open web port/service in this session?"""
    for f in get_findings(con, sid):
        if f.get("tool") != "nmap":
            continue
        if str(f.get("port", "")) in WEB_PORTS:
            return True
        blob = f"{f.get('name','')} {f.get('detail','')}".lower()
        if "http" in blob:
            return True
    return False


def ffuf_scan(target, cfg, timeout, con, sid) -> str:
    if not tool_available("ffuf"):
        return "ffuf not installed — skipped."
    wl = (cfg.get("wordlists", {}) or {}).get("content", "")
    if not wl or not os.path.exists(wl):
        return f"ffuf skipped — content wordlist not found ({wl})."
    os.makedirs(DATA_DIR, exist_ok=True)
    out = os.path.join(DATA_DIR, "ffuf.json")
    url = f"http://{target}/FUZZ"
    r = run(["ffuf", "-w", wl, "-u", url, "-mc", "200,301,302",
             "-of", "json", "-o", out], timeout)
    if not os.path.exists(out):
        return f"ffuf could not run ({r.reason or 'error'})."
    try:
        data = json.load(open(out))
    except (json.JSONDecodeError, OSError):
        return "ffuf: no parseable output."
    n = 0
    for res in data.get("results", []):
        add_finding(con, sid, "ffuf", target, "",
                    f"path found: {res.get('url','')}",
                    "low", f"status={res.get('status','')}")
        n += 1
    return f"ffuf: {n} path(s) found." if n else "ffuf: no content found."


def nuclei_scan(target, timeout, con, sid) -> str:
    if not tool_available("nuclei"):
        return "nuclei not installed — skipped."
    os.makedirs(DATA_DIR, exist_ok=True)
    out = os.path.join(DATA_DIR, "nuclei.json")
    r = run(["nuclei", "-target", target, "-silent",
             "-jsonl-export", out], timeout)
    if not os.path.exists(out):
        return f"nuclei could not run ({r.reason or 'error'})."
    n = 0
    for row in _iter_jsonl(open(out).read()):
        info = row.get("info", {}) if isinstance(row, dict) else {}
        sev = info.get("severity", "info")
        name = info.get("name", row.get("template-id", "finding"))
        host = _first(row, "host", "matched-at", "matched")
        tid = row.get("template-id", "")
        matched = _first(row, "matched-at", "matched", "host")
        classif = info.get("classification", {}) or {}
        cves = classif.get("cve-id") or []
        if isinstance(cves, str):
            cves = [cves]
        bits = []
        if tid:
            bits.append(tid)
        if cves:
            bits.append(", ".join(cves))
        if matched and matched != host:
            bits.append(f"at {matched}")
        detail = " | ".join(bits)[:200]
        add_finding(con, sid, "nuclei", host, "", name, sev, detail)
        n += 1
    return f"nuclei: {n} finding(s)." if n else "nuclei: no findings."


# ---- single-tool dispatch ---------------------------------------------

# Tools a user can run on their own, with a one-line description.
RECON_TOOLS = {
    "nmap":      "Port & service scan (works on an IP or a host)",
    "ffuf":      "Web content discovery (http://<target>/FUZZ)",
    "nuclei":    "Known-vulnerability templates",
    "subfinder": "Passive subdomain enumeration (domains only)",
    "dnsx":      "Resolve a host to its IP address(es) (domains only)",
    "httpx":     "Probe for live web hosts (works on an IP or a host)",
}


def run_single(tool: str, target: str, cfg: dict, con, sid) -> str:
    """Run one recon tool by name. Returns a note string (what happened)."""
    ok, reason = applicable(tool, target)
    if not ok:
        return reason
    timeouts = cfg.get("timeouts_seconds", {}) or {}
    default_t = timeouts.get("default", 300)
    if tool == "nmap":
        return nmap_scan(target, timeouts.get("nmap", 600), con, sid)
    if tool == "ffuf":
        return ffuf_scan(target, cfg, timeouts.get("ffuf", 300), con, sid)
    if tool == "nuclei":
        return nuclei_scan(target, timeouts.get("nuclei", 900), con, sid)
    if tool == "subfinder":
        _, note = subdomains(target, default_t, con, sid)
        return note
    if tool == "dnsx":
        # Standalone: resolve the single target host to its A record(s).
        return resolve([target], default_t, con, sid) or "dnsx: nothing to resolve."
    if tool == "httpx":
        return web_probe(target, default_t, con, sid)
    return f"unknown tool: {tool}"


# ---- orchestration ----------------------------------------------------

def run_all(target, cfg, con, sid) -> list[str]:
    """Service-aware full assessment. Returns a list of per-tool notes.

    Order: for a domain, enumerate subdomains / live web hosts first; then
    nmap on everything; then ffuf only if nmap found a web port; then nuclei
    (which carries templates for many non-web services too).
    """
    timeouts = cfg.get("timeouts_seconds", {}) or {}
    default_t = timeouts.get("default", 300)
    notes: list[str] = []
    ttype = target_type(target)

    if ttype == "domain":
        hosts, n = subdomains(target, default_t, con, sid)
        notes.append(n)
        rn = resolve(hosts, default_t, con, sid)
        if rn:
            notes.append(rn)
        notes.append(web_probe(target, default_t, con, sid))
    else:
        notes.append("Target is an IP — skipping subdomain/DNS tools "
                     "(subfinder, dnsx).")
        # httpx still applies to an IP: probe it for a live web service.
        notes.append(web_probe(target, default_t, con, sid))

    notes.append(nmap_scan(target, timeouts.get("nmap", 600), con, sid))

    if has_web_service(con, sid):
        notes.append(ffuf_scan(target, cfg, timeouts.get("ffuf", 300),
                               con, sid))
    else:
        notes.append("ffuf skipped — no web service found by nmap.")

    notes.append(nuclei_scan(target, timeouts.get("nuclei", 900), con, sid))
    return notes
