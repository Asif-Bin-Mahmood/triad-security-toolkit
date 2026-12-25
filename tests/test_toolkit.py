"""Tests for the toolkit's safety core and data/report layers.

These cover the parts that do NOT need external security tools installed:
the scope gate, the database, nmap-XML parsing, and the report builder
with the rule-based fallback. Run with:  pytest -q  (from sectoolkit/)
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import db
import scope
import report
from modules import recon
from modules import credential
from modules import stego
from runner import ToolResult


@pytest.fixture
def con(tmp_path):
    c = db.connect(str(tmp_path / "t.db"))
    db.init_db(c)
    return c


@pytest.fixture
def cfg():
    return {
        "allowed_targets": [],  # empty = run against any target
        "timeouts_seconds": {"default": 5},
        "wordlists": {},
        "output": "both",
        "llm": {"provider": "groq", "groq_model": "m",
                "gemini_model": "m", "max_calls_per_session": 1},
    }


# ---- optional allow-list ----------------------------------------------

def test_no_allowlist_allows_any_target(cfg):
    ok, reason = scope.is_allowed("10.0.0.1", cfg)
    assert ok is True and reason == ""


def test_allowlist_permits_listed_target():
    cfg = {"allowed_targets": ["192.168.56.6"]}
    ok, _ = scope.is_allowed("192.168.56.6", cfg)
    assert ok is True


def test_allowlist_refuses_unlisted_target():
    cfg = {"allowed_targets": ["192.168.56.6"]}
    ok, reason = scope.is_allowed("8.8.8.8", cfg)
    assert ok is False and "allow-list" in reason


def test_empty_target_refused(cfg):
    ok, _ = scope.is_allowed("", cfg)
    assert ok is False


# ---- database ---------------------------------------------------------

def test_db_insert_and_read(con):
    sid = db.new_session(con, "192.168.56.101", "recon")
    db.add_finding(con, sid, "nmap", "192.168.56.101", "80",
                   "open port: http", "info", "Apache")
    rows = db.get_findings(con, sid)
    assert len(rows) == 1
    assert rows[0]["tool"] == "nmap"
    assert rows[0]["port"] == "80"


# ---- nmap XML parsing (no nmap binary needed) -------------------------

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <address addr="192.168.56.101" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="22">
    <state state="open"/><service name="ssh" product="OpenSSH" version="8.2"/>
   </port>
   <port protocol="tcp" portid="23">
    <state state="closed"/><service name="telnet"/>
   </port>
   <port protocol="tcp" portid="80">
    <state state="open"/><service name="http" product="Apache"/>
   </port>
  </ports>
 </host>
</nmaprun>"""


def test_parse_nmap_xml(con, tmp_path):
    xml = tmp_path / "scan.xml"
    xml.write_text(NMAP_XML)
    sid = db.new_session(con, "192.168.56.101", "recon")
    recon.parse_nmap(str(xml), con, sid)
    rows = db.get_findings(con, sid)
    # only the two OPEN ports become findings
    assert len(rows) == 2
    ports = sorted(r["port"] for r in rows)
    assert ports == ["22", "80"]


# ---- report builder + rule-based fallback -----------------------------

def test_rule_based_summary_counts():
    findings = [
        {"severity": "high", "tool": "nuclei", "name": "x", "host": "h"},
        {"severity": "info", "tool": "nmap", "name": "y", "host": "h"},
        {"severity": "critical", "tool": "nuclei", "name": "z", "host": "h"},
    ]
    s = report._rule_based_summary(findings)
    assert "3 findings" in s
    assert "critical: 1" in s and "high: 1" in s


def test_rule_based_summary_dedups_repeats():
    # The core fix: a finding repeated many times is shown ONCE with a count,
    # not listed over and over (which made the old report look corrupted).
    findings = [{"severity": "high", "tool": "nuclei",
                 "name": "FTP credential weakness", "host": "h",
                 "port": "21", "detail": ""} for _ in range(8)]
    s = report._rule_based_summary(findings)
    assert s.count("FTP credential weakness") == 1
    assert "×8" in s


def test_build_report_without_api_keys(con, cfg, tmp_path, monkeypatch):
    # ensure no keys -> must fall back, never crash
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    sid = db.new_session(con, "192.168.56.101", "recon")
    db.add_finding(con, sid, "nuclei", "192.168.56.101", "",
                   "CVE-xxxx", "high", "detail")
    paths = report.build(con, sid, cfg, out_dir=str(tmp_path))
    assert paths["summary_source"] == "rule-based"
    for k in ("json", "markdown", "html"):
        assert os.path.exists(paths[k])
    # raw findings must be present in the JSON report
    import json
    data = json.load(open(paths["json"]))
    assert len(data["findings"]) == 1
    assert data["findings"][0]["severity"] == "high"
    # markdown contains the finding
    assert "CVE-xxxx" in open(paths["markdown"]).read()


def test_credential_identifies_md5(con):
    sid = db.new_session(con, "hashes.txt", "credential")
    cands = credential.identify("5f4dcc3b5aa765d61d8327deb882cf99", 60, con, sid)
    names = [c.get("name") for c in cands]
    assert "MD5" in names
    # the top candidate carries a hashcat mode and a john format
    assert cands[0].get("hashcat") is not None
    rows = db.get_findings(con, sid)
    # only the single most-likely type is recorded, not every candidate
    type_rows = [r for r in rows if "most likely type" in r["name"]]
    assert len(type_rows) == 1


def test_stegseek_found_passphrase_in_stderr(con, tmp_path, monkeypatch):
    # Regression: success must be detected from the "Found passphrase"
    # line even when it is on stderr and the exit code is non-zero.
    img = tmp_path / "hidden.jpg"
    img.write_bytes(b"\xff\xd8\xff\xe0 fake jpeg")
    wl = tmp_path / "wl.txt"
    wl.write_text("password\n")

    def fake_run(cmd, timeout):
        assert cmd[0] == "stegseek"
        return ToolResult(False, "", '[i] Found passphrase: "password"', 1)

    monkeypatch.setattr(stego, "run", fake_run)
    monkeypatch.setattr(stego, "tool_available", lambda n: True)
    sid = db.new_session(con, "hidden.jpg", "stego")
    stego.steghide_check(str(img), 30, con, sid, password=None, wordlist=str(wl))
    rows = db.get_findings(con, sid)
    assert len(rows) == 1
    # a passphrase guessed from a wordlist is a weak-secret finding (medium)
    assert rows[0]["severity"] == "medium"
    assert "recovered" in rows[0]["name"].lower()


def test_stego_no_data_when_nothing_found(con, tmp_path, monkeypatch):
    img = tmp_path / "plain.jpg"
    img.write_bytes(b"\xff\xd8\xff\xe0 fake jpeg")
    wl = tmp_path / "wl.txt"
    wl.write_text("password\n")

    def fake_run(cmd, timeout):
        return ToolResult(False, "", "[!] no match", 1)

    monkeypatch.setattr(stego, "run", fake_run)
    monkeypatch.setattr(stego, "tool_available", lambda n: True)
    sid = db.new_session(con, "plain.jpg", "stego")
    stego.steghide_check(str(img), 30, con, sid, password=None, wordlist=str(wl))
    rows = db.get_findings(con, sid)
    assert rows[0]["severity"] == "info"
    assert "no data" in rows[0]["name"].lower()


def test_ai_summary_falls_back_cleanly(cfg, monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    text, src = report.ai_summary(
        [{"severity": "low", "tool": "ffuf", "name": "p", "host": "h"}],
        "192.168.56.101", cfg)
    assert src == "rule-based"
    assert "1 findings" in text
    # a missing key must NOT produce a scary "[AI summary unavailable...]" prefix
    assert "unavailable" not in text.lower()


def test_compact_prompt_stays_small_for_big_scans():
    # A large scan must not produce an oversized LLM prompt (free TPM caps).
    findings = []
    for i in range(400):
        sev = "info" if i % 2 else "high"
        findings.append({"severity": sev, "tool": "nuclei",
                         "name": f"finding {i}", "host": "h",
                         "port": "", "detail": "x" * 200})
    prompt = report._findings_to_prompt(findings, "192.168.56.6")
    assert len(prompt) <= 9200  # bounded regardless of finding count
    assert "Severity breakdown" in prompt


def test_target_typing_and_applicability():
    assert recon.target_type("192.168.56.6") == "ip"
    assert recon.target_type("example.com") == "domain"
    ok, reason = recon.applicable("subfinder", "192.168.56.6")
    assert ok is False and "domain" in reason
    assert recon.applicable("nmap", "192.168.56.6")[0] is True
    assert recon.applicable("subfinder", "example.com")[0] is True


def test_has_web_service(con):
    sid = db.new_session(con, "192.168.56.6", "recon")
    db.add_finding(con, sid, "nmap", "192.168.56.6", "22",
                   "open port: ssh", "info", "OpenSSH")
    assert recon.has_web_service(con, sid) is False
    db.add_finding(con, sid, "nmap", "192.168.56.6", "80",
                   "open port: http", "info", "Apache")
    assert recon.has_web_service(con, sid) is True


def test_history_and_counts(con):
    s1 = db.new_session(con, "192.168.56.6", "recon:nmap")
    db.add_finding(con, s1, "nmap", "192.168.56.6", "80", "open: http", "info", "")
    db.add_finding(con, s1, "nuclei", "192.168.56.6", "", "RCE", "high", "")
    sessions = db.list_sessions(con)
    assert sessions[0]["id"] == s1
    assert sessions[0]["findings"] == 2
    counts = db.severity_counts(con, s1)
    assert counts.get("high") == 1 and counts.get("info") == 1
