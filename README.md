# MWAVS

Modular Web Application Vulnerability Scanner

[![Python CI](https://github.com/r0zx/mwavs/actions/workflows/ci.yml/badge.svg)](https://github.com/r0zx/mwavs/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

MWAVS is a plugin-based web vulnerability scanner written in Python. Each OWASP check is implemented as a separate plugin, paired with an interactive Rich terminal console (`cyber_console.py`), a CLI runner, and HTML/JSON/TXT report output.

> Only scan targets you own or have permission to test.

## Checks

| Plugin | Issue | What it tests |
| :--- | :--- | :--- |
| `headers` | Security Headers | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, server leaks |
| `xss` | Reflected XSS | Context-aware reflection checks via `BeautifulSoup4` / `lxml` |
| `js_xss` | DOM / JS Sink XSS | JavaScript sink probing |
| `sqli` | SQL Injection | Error-based checks for MySQL, PostgreSQL, MSSQL, and Oracle |
| `lfi` | Path Traversal / LFI | Directory traversal payloads (`/etc/passwd`, `win.ini`) |
| `idor` | IDOR | Object and account ID boundary checks |
| `openredirect` | Open Redirect | Parameter injection against `Location` headers |
| `ssrf` | SSRF | Loopback and cloud metadata endpoint probes |
| `cors` | CORS Misconfiguration | Wildcard, reflected origin, and `null` origin checks |
| `dir` | Directory Discovery | Wordlist fuzzing with 404 baseline calibration |

## Setup

Requires Python 3.10+.

```bash
git clone https://github.com/r0zx/mwavs.git
cd mwavs

python -m venv venv
# Windows PowerShell:
.\venv\Scripts\Activate.ps1
# Linux / macOS:
# source venv/bin/activate

pip install -r requirements.txt
```

## Usage

### Interactive Console

```bash
python cyber_console.py
```

### CLI

```powershell
# Security headers audit
.\run_mwavs.bat --url "http://127.0.0.1:8888/" --scan headers --output html --output-file reports/headers_report.html

# Reflected XSS with request delay
.\run_mwavs.bat --url "http://127.0.0.1:8888/xss?query=test" --scan xss --delay 0.2 --output html --output-file reports/xss_report.html

# Multi-module scan
.\run_mwavs.bat --url "http://127.0.0.1:8888/sqli?id=1" --scan sqli,headers,lfi --output html --output-file reports/scan_report.html
```

### Local Test Server

A small vulnerable test server is included in `demo_environment/` for safe local testing:

```bash
python demo_environment/vulnerable_demo_server.py 8888
```

## Tests

```powershell
# PowerShell
$env:PYTHONPATH="mwavs-main-original"
pytest mwavs-main-original/tests -v
```

```bash
# Linux / macOS
PYTHONPATH=mwavs-main-original pytest mwavs-main-original/tests -v
```

## Layout

```text
mwavs/
├── cyber_console.py        # Interactive terminal console
├── run_mwavs.bat           # Windows CLI wrapper
├── requirements.txt        # Python dependencies
├── demo_environment/       # Local vulnerable test server
├── reports/                # Generated scan reports
└── mwavs-main-original/    # Core engine, plugins, reporters, and tests
    ├── mwavs/
    │   ├── cli/
    │   ├── core/
    │   ├── plugins/
    │   └── reports/
    └── tests/
```

## License

[MIT](LICENSE)
