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
        "allowed_targets": ["192.168.56.101", "scanme.nmap.org"],
        "nmap_only_targets": ["scanme.nmap.org"],
        "timeouts_seconds": {"default": 5},
        "wordlists": {},
        "llm": {"provider": "groq", "groq_model": "m",
                "gemini_model": "m", "max_calls_per_session": 1},
    }


# ---- scope gate -------------------------------------------------------

def test_scope_refuses_unlisted_target(con, cfg):
    with pytest.raises(scope.ScopeError, match="not in the allow-list"):
        scope.check_scope("10.0.0.1", cfg, con, "recon",
                          confirm_fn=lambda t: True)


def test_scope_allows_listed_target_and_logs(con, cfg):
    ok = scope.check_scope("192.168.56.101", cfg, con, "recon",
                           confirm_fn=lambda t: True)
    assert ok is True
    rows = con.execute("SELECT * FROM authorizations").fetchall()
    assert len(rows) == 1
    assert rows[0]["target"] == "192.168.56.101"
    assert rows[0]["confirmed_at"]  # timestamp recorded


def test_scope_blocks_nuclei_on_nmap_only(con, cfg):
    with pytest.raises(scope.ScopeError, match="nmap only"):
        scope.check_scope("scanme.nmap.org", cfg, con, "nuclei",
                          confirm_fn=lambda t: True)


def test_scope_allows_recon_on_nmap_only(con, cfg):
    # recon is allowed on an nmap-only host (it runs nmap only); the
    # web tools are what get blocked there.
    assert scope.check_scope("scanme.nmap.org", cfg, con, "recon",
                             confirm_fn=lambda t: True) is True


def test_scope_refuses_when_not_confirmed(con, cfg):
    with pytest.raises(scope.ScopeError, match="not confirmed"):
        scope.check_scope("192.168.56.101", cfg, con, "recon",
                          confirm_fn=lambda t: False)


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
    assert "Total findings: 3" in s
    assert "high=1" in s and "critical=1" in s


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
    assert any("possible type" in r["name"] for r in rows)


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
    assert rows[0]["severity"] == "high"
    assert "found" in rows[0]["name"].lower()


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
    assert "Total findings: 1" in text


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
