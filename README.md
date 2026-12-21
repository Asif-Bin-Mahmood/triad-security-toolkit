# TRIAD

**Integrated Security Assessment Toolkit**: reconnaissance, credential recovery and steganography in one terminal app.

![TRIAD](assets/screenshot.png)

TRIAD orchestrates well-known open-source security tools from a single
interactive menu. It runs reconnaissance against a host or domain, identifies
and cracks password hashes, and inspects files for hidden data. Every result
is stored in one SQLite database and written up as a JSON, Markdown and HTML
report with an AI-assisted summary, or a rule-based summary when no API key is
set.

The name is a nod to the CIA triad: three modules, one toolkit.

## Features

- **Reconnaissance**: discover and scan a host or domain with nmap, ffuf,
  nuclei, subfinder, dnsx and httpx.
- **Credential recovery**: identify hashes with name-that-hash and recover
  them with hashcat or John the Ripper.
- **Steganography**: inspect images and audio for hidden data with exiftool,
  binwalk, zsteg, steghide and stegseek.
- **Full assessment**: automated end-to-end scan of a host, choosing tools
  based on the services it finds.
- **Tools status**: shows which external tools are installed and which are
  missing. Missing tools are skipped, never fatal.
- **Saved reports**: open any previous report.
- **Scan history**: review past runs, stored in SQLite, with an audit log in
  `data/triad.log`.
- **Flexible output**: print findings in the terminal, write a report, or
  both.
- **Optional allow-list**: restrict TRIAD to an approved set of targets for
  shared or lab environments.

## Requirements

- Linux
- Python 3.10+
- The external tools you want to use, installed and on your `PATH`:

| Module | Tools |
|---|---|
| Reconnaissance | `nmap`, `ffuf`, `nuclei`, `subfinder`, `dnsx`, `httpx` |
| Credential recovery | `hashcat`, `john` |
| Steganography | `exiftool`, `binwalk`, `zsteg`, `steghide`, `stegseek` |

Python dependencies are listed in [`requirements.txt`](requirements.txt).

## Installation

```bash
git clone https://github.com/Asif-Bin-Mahmood/triad-security-toolkit.git
cd triad-security-toolkit

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Check which external tools are available:

```bash
python main.py tools
```

## Configuration

### API key (optional)

The AI-written report summary uses Groq, with Gemini as a backup. Copy the
example file and add your key:

```bash
cp .env.example .env
# then edit .env and set GROQ_API_KEY (and optionally GEMINI_API_KEY)
```

Without an API key, TRIAD still produces a full report using its built-in
rule-based summary.

### `config.yaml`

| Setting | Purpose |
|---|---|
| `allowed_targets` | Optional allow-list. Empty means any target is accepted. |
| `timeouts_seconds` | Per-tool time limits, so one slow scan never freezes the program. |
| `wordlists` | Paths to the content-discovery and password wordlists. |
| `output` | Default output mode: `terminal`, `report` or `both`. |
| `llm` | AI provider and model names for the report summary. |

## Usage

Launch the interactive menu:

```bash
./run.sh
```

`run.sh` adds the Go tool paths, loads your `.env`, and opens the menu.
`python main.py` with no arguments opens the same menu.

```
1  Reconnaissance       Discover and scan a host or domain
2  Credential recovery  Identify and recover password hashes
3  Steganography        Inspect a file for hidden data
4  Full assessment      Automated end-to-end scan of a host
5  Tools status         Check which tools are installed
6  Saved reports        Open a previous report
7  Scan history         Review past runs
8  About                Version and project info
0  Quit
```

### Command line

Every module is also available as a sub-command for scripting:

```bash
python main.py recon example.com                      # full recon
python main.py recon 192.168.56.6 --tool nmap         # a single tool
python main.py recon 192.168.56.6 --output terminal   # no report files
python main.py credential hashes.txt                  # identify and crack
python main.py credential hashes.txt --no-crack       # identify only
python main.py stego image.png --tool exiftool        # a single tool
python main.py history                                # past runs
python main.py --version
```

`--tool` picks one tool (default `all`). `--output` is `terminal`, `report`
or `both`.

## Project structure

```
.
├── main.py            Interactive menu and CLI commands
├── runner.py          Runs external tools safely (argument lists + timeouts)
├── scope.py           Target validation and optional allow-list
├── db.py              SQLite data layer
├── report.py          JSON / Markdown / HTML reports and AI summary
├── tlog.py            Audit log
├── modules/
│   ├── recon.py       Reconnaissance tools
│   ├── credential.py  Hash identification and cracking
│   └── stego.py       Steganography tools
├── tests/             pytest suite
├── assets/            Screenshots
├── data/              Database, reports and logs (created at runtime)
├── config.yaml        Configuration
├── requirements.txt   Python dependencies
└── run.sh             Launcher
```

## Tests

```bash
python -m pytest -q
```

The tests cover target validation, the database, nmap XML parsing and the
report builder. None of them need the external tools installed.

## Legal and ethical use

TRIAD is intended **only for authorized security testing and education**.
Use it only on systems you own or have explicit written permission to test.
Scanning, cracking or probing systems without authorization is illegal in
most countries. The authors accept no responsibility for misuse or damage
caused by this software.

## Author

**Durbol Shikari**, developed by Asif Bin Mahmood.
