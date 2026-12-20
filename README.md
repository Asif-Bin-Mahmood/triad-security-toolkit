# TRIAD — Security Assessment Toolkit

*by Durbol Shikari*

> **TRIAD** — three modules (reconnaissance, credential recovery,
> steganography), a nod to the CIA triad. Launch it with `./run.sh`.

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
`python main.py tools` to see which are present. Missing tools are
skipped and recorded, never fatal.

### AI report key (optional)

```bash
export GROQ_API_KEY="your_key"      # main
export GEMINI_API_KEY="your_key"    # backup
```

Put a **current free** model name in `config.yaml` (the free lists
change). With no key set, the report still builds using a deterministic
rule-based summary.

## Use — the menu (no commands to memorise)

Just launch:

```bash
./run.sh
```

This opens the interactive menu:

```
1  Reconnaissance      (nmap / ffuf / nuclei / …)
2  Credential recovery (identify & crack hashes)
3  Steganography       (inspect an image / audio file)
4  Full assessment     (all recon tools on a host)
5  Tools status
6  Saved reports
7  Scan history
8  About
0  Quit
```

Findings print with colour-coded severities and a counts summary; every
run is appended to an audit log (`data/triad.log`); scan history lives in
the database (menu 7, or `python main.py history`); and
`python main.py --version` / `about` identify the tool.

Each module lets you run **a single tool** (just nmap, just ffuf, just
exiftool, …) **or a full run**, then choose how you want the results:

```
Output: terminal | report | both
```

- **terminal** — just print the findings table, no files
- **report**   — write the JSON + Markdown + HTML report
- **both**     — do both (the default)

Running `python main.py` with no arguments opens the same menu.

### Targets and the optional allow-list

By default TRIAD runs against any target you give it, like an ordinary
scanner. If you want a hard guard rail (e.g. a shared lab), fill in
`allowed_targets` in `config.yaml`; when it's non-empty, only those
targets are accepted. Leave it empty for no restriction.

### AI report key (optional)

To enable the AI summary, save your key once:

```bash
mkdir -p ~/.config && echo 'export GROQ_API_KEY=your_key' > ~/.config/sectoolkit.env
```

`run.sh` loads it automatically (the file is outside the repo, never
committed). Put a current **free** model name in `config.yaml`. Without a
key, the toolkit still produces a full report using a rule-based summary.

### Sub-commands (for scripting / CI)

```bash
python main.py tools                                  # what's installed
python main.py recon 192.168.56.6                     # full recon
python main.py recon 192.168.56.6 --tool nmap         # just one tool
python main.py recon 192.168.56.6 --output terminal   # no report files
python main.py credential hashes.txt                  # identify + crack
python main.py credential hashes.txt --no-crack       # identify only
python main.py stego pic.png --tool exiftool          # just one tool
```

`--tool` picks a single tool (default `all`); `--output` is
`terminal | report | both` (default from `config.yaml`).

## Tests

```bash
cd sectoolkit && venv/bin/python -m pytest -q
```

The suite covers the scope gate (refuses unlisted targets, blocks
ffuf/nuclei on nmap-only hosts, requires confirmation), the database,
nmap-XML parsing, and the report builder with its rule-based fallback —
none of which need the external tools installed.
