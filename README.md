# Integrated Security Assessment Toolkit

A terminal toolkit that orchestrates well-known security tools against a
**closed lab you own**, stores every result in one SQLite database, and
writes a report with an AI-assisted (or rule-based) summary.

> **Authorised use only.** Nothing active runs until the scope gate
> confirms the target is in `config.yaml`'s allow-list and you confirm
> ownership. Build the lab (DVWA, Metasploitable) on a host-only network
> first — see the build manual, section 1.

## Layout

```
sectoolkit/
  main.py          terminal menu + subcommands (interface layer)
  config.yaml      allow-list, timeouts, wordlists, LLM model name
  scope.py         the authorisation / allow-list gate (SAFETY CORE)
  db.py            SQLite data layer
  runner.py        runs an external tool safely (arg-list + timeout)
  report.py        builds JSON/Markdown/HTML + AI summary (+ fallback)
  modules/
    recon.py       subfinder, dnsx, httpx, nmap, ffuf, nuclei
    credential.py  name-that-hash, hashcat, John
    stego.py       exiftool, binwalk, zsteg, steghide/stegseek
  data/            SQLite file and reports are written here
  tests/           pytest suite for the safety core + data/report layers
```

## Setup

```bash
cd sectoolkit
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

The external security tools (nmap, nuclei, hashcat, exiftool, ...) are
installed separately — see the build manual, section 2. Run
`python main.py doctor` to see which are present. Missing tools are
skipped and recorded, never fatal.

### AI report key (optional)

```bash
export GROQ_API_KEY="your_key"      # main
export GEMINI_API_KEY="your_key"    # backup
```

Put a **current free** model name in `config.yaml` (the free lists
change). With no key set, the report still builds using a deterministic
rule-based summary.

## Use

```bash
python main.py doctor                      # what's installed
python main.py menu                         # interactive menu
python main.py recon 192.168.56.101         # scope-gated active scan
python main.py credential hashes.txt        # local hash file only
python main.py stego suspicious.png         # local file only
```

`recon` asks you to confirm authorisation; pass `--yes` only in a lab/CI
context where you have already confirmed it.

## Tests

```bash
cd sectoolkit && venv/bin/python -m pytest -q
```

The suite covers the scope gate (refuses unlisted targets, blocks
ffuf/nuclei on nmap-only hosts, requires confirmation), the database,
nmap-XML parsing, and the report builder with its rule-based fallback —
none of which need the external tools installed.
