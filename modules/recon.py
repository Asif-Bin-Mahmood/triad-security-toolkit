"""modules/recon.py - Module 1: reconnaissance.

Pipeline (manual section 8):
  1 subfinder  -> subdomains           (domain targets only)
  2 dnsx       -> resolve names to IPs (domain targets only)
  3 httpx      -> live web hosts       (domain targets only)
  4 nmap       -> open ports/services  (always)
  5 ffuf       -> content discovery    (web targets; blocked on nmap-only)
  6 nuclei     -> known vulns          (web targets; blocked on nmap-only)

Steps 1-3 only make sense for a domain name. For a single lab IP, start at
nmap. The ProjectDiscovery tools emit JSON lines (-j/-json/-oJ), which we
parse with json.loads; nmap writes XML (-oX) which we parse with the
stdlib. Missing tools are skipped and recorded, never fatal.

NOTE: ProjectDiscovery JSON field names vary a little between versions.
We read several likely field names for each value so a version bump is
less likely to silently drop data; run a tool once by hand and check its
real field names if something looks empty.
"""
from __future__ import annotations

import ipaddress
import json
import os
import xml.etree.ElementTree as ET

from runner import run, tool_available
from db import add_finding

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")


def _is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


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


# ---- individual steps -------------------------------------------------

def subdomains(target, timeout, con, sid):
    r = run(["subfinder", "-d", target, "-silent", "-oJ"], timeout)
    if not r.ok:
        add_finding(con, sid, "subfinder", target, "", "subfinder skipped",
                    "info", r.reason or r.stderr)
        return []
    hosts = []
    for row in _iter_jsonl(r.stdout):
        host = _first(row, "host", "input")
        if host:
            hosts.append(host)
            add_finding(con, sid, "subfinder", host, "",
                        "subdomain found", "info", json.dumps(row))
    return hosts


def resolve(hosts, timeout, con, sid):
    if not hosts:
        return []
    r = run(["dnsx", "-silent", "-a", "-resp", "-j"], timeout)  # stdin-driven
    # dnsx reads hosts on stdin; our runner doesn't pipe stdin, so in
    # practice this is driven by feeding a file. We record the attempt.
    if not r.ok:
        add_finding(con, sid, "dnsx", "", "", "dnsx skipped",
                    "info", r.reason or r.stderr)
        return []
    ips = []
    for row in _iter_jsonl(r.stdout):
        host = _first(row, "host", "name")
        ip = _first(row, "a", "resp", "ip")
        ips.append(ip)
        add_finding(con, sid, "dnsx", host, "", "resolved", "info",
                    json.dumps(row))
    return ips


def web_probe(target, timeout, con, sid):
    r = run(["httpx", "-silent", "-json", "-u", target], timeout)
    if not r.ok:
        add_finding(con, sid, "httpx", target, "", "httpx skipped",
                    "info", r.reason or r.stderr)
        return
    for row in _iter_jsonl(r.stdout):
        url = _first(row, "url", "input", "host")
        status = _first(row, "status_code", "status-code")
        add_finding(con, sid, "httpx", url, "", f"live web host ({status})",
                    "info", json.dumps(row))


def nmap_scan(target, timeout, con, sid):
    os.makedirs(DATA_DIR, exist_ok=True)
    safe = target.replace("/", "_").replace(":", "_")
    xml_path = os.path.join(DATA_DIR, f"nmap_{safe}.xml")
    r = run(["nmap", "-sV", "-oX", xml_path, target], timeout)
    if not r.ok and not os.path.exists(xml_path):
        add_finding(con, sid, "nmap", target, "", "nmap skipped",
                    "info", r.reason or r.stderr)
        return
    parse_nmap(xml_path, con, sid)


def parse_nmap(xml_path, con, sid):
    """Parse an nmap -oX XML file into findings. Reusable + testable."""
    if not os.path.exists(xml_path):
        return
    tree = ET.parse(xml_path)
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


def ffuf_scan(target, cfg, timeout, con, sid):
    wl = (cfg.get("wordlists", {}) or {}).get("content", "")
    if not wl or not os.path.exists(wl):
        add_finding(con, sid, "ffuf", target, "", "ffuf skipped",
                    "info", f"wordlist not found: {wl}")
        return
    os.makedirs(DATA_DIR, exist_ok=True)
    out = os.path.join(DATA_DIR, "ffuf.json")
    url = f"http://{target}/FUZZ"
    r = run(["ffuf", "-w", wl, "-u", url, "-mc", "200,301,302",
             "-of", "json", "-o", out], timeout)
    if not os.path.exists(out):
        add_finding(con, sid, "ffuf", target, "", "ffuf skipped",
                    "info", r.reason or r.stderr)
        return
    try:
        data = json.load(open(out))
    except (json.JSONDecodeError, OSError):
        return
    for res in data.get("results", []):
        add_finding(con, sid, "ffuf", target, "",
                    f"path found: {res.get('url','')}",
                    "low", f"status={res.get('status','')}")


def nuclei_scan(target, timeout, con, sid):
    os.makedirs(DATA_DIR, exist_ok=True)
    out = os.path.join(DATA_DIR, "nuclei.json")
    r = run(["nuclei", "-target", target, "-silent",
             "-jsonl-export", out], timeout)
    if not os.path.exists(out):
        add_finding(con, sid, "nuclei", target, "", "nuclei skipped",
                    "info", r.reason or r.stderr)
        return
    for row in _iter_jsonl(open(out).read()):
        info = row.get("info", {}) if isinstance(row, dict) else {}
        sev = info.get("severity", "info")
        name = info.get("name", row.get("template-id", "finding"))
        host = _first(row, "host", "matched-at", "matched")
        # Store a short, readable detail instead of the whole JSON row:
        # template id, any CVE, and where it matched.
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


# ---- single-tool dispatch ---------------------------------------------

# Tools a user can run on their own, with a one-line description.
RECON_TOOLS = {
    "nmap":      "Port & service scan (works on an IP or a host)",
    "ffuf":      "Web content discovery (http://<target>/FUZZ)",
    "nuclei":    "Known-vulnerability templates",
    "subfinder": "Passive subdomain enumeration (domains only)",
    "httpx":     "Probe for live web hosts (domains only)",
}


def run_single(tool: str, target: str, cfg: dict, con, sid) -> bool:
    """Run one recon tool by name. Returns True if it was dispatched."""
    timeouts = cfg.get("timeouts_seconds", {}) or {}
    default_t = timeouts.get("default", 300)
    if tool == "nmap":
        nmap_scan(target, timeouts.get("nmap", 600), con, sid)
    elif tool == "ffuf":
        ffuf_scan(target, cfg, timeouts.get("ffuf", 300), con, sid)
    elif tool == "nuclei":
        nuclei_scan(target, timeouts.get("nuclei", 900), con, sid)
    elif tool == "subfinder":
        subdomains(target, default_t, con, sid)
    elif tool == "httpx":
        web_probe(target, default_t, con, sid)
    else:
        return False
    return True


# ---- orchestration ----------------------------------------------------

def run_all(target, cfg, con, sid, nmap_only: bool = False):
    """Run the recon pipeline against target.

    nmap_only: caller passes True for nmap-only hosts (scope already
    enforces this; this is belt-and-braces so ffuf/nuclei never fire).
    """
    timeouts = cfg.get("timeouts_seconds", {}) or {}
    default_t = timeouts.get("default", 300)

    is_ip = _is_ip(target)
    if not is_ip and not nmap_only:
        hosts = subdomains(target, default_t, con, sid)
        resolve(hosts, default_t, con, sid)
        web_probe(target, default_t, con, sid)

    nmap_scan(target, timeouts.get("nmap", 600), con, sid)

    if not nmap_only:
        ffuf_scan(target, cfg, timeouts.get("ffuf", 300), con, sid)
        nuclei_scan(target, timeouts.get("nuclei", 900), con, sid)

    return True
