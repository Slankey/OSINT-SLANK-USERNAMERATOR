# OSINT-SLANK-USERNAMERATOR

Username enumeration tool that checks if a username exists across 70+ public platforms. Produces color-coded terminal output and/or styled HTML/TXT reports.

## Features

- Scans 70+ platforms across social media, gaming, developer, video, music, forums, creative, and professional categories
- Concurrent scanning (8 threads) or sequential mode with rate limiting
- GitHub API integration for richer profile data
- HaveIBeenPwned breach detection
- False-positive reduction: username-on-page verification, soft-404 detection
- 403/redirect responses marked as unverifiable (not reported as hits)
- HTML report with dark hacker-style theme
- Plain text report
- GUI launcher (double-click `launcher.pyw`)
- Per-platform username overrides (e.g. different YouTube handle)

## Quick Start

### GUI
Double-click `launcher.pyw` — enter a username, pick output format, hit SCAN.

### CLI
```
python osint_analyzer.py <username>
python osint_analyzer.py <username> --output all
python osint_analyzer.py <username> --sequential
python osint_analyzer.py <username> --steam-url https://steamcommunity.com/id/example
```

## Install

```
pip install -r requirements.txt
```

Requires Python 3.10+.

## Reports

Reports are saved to `reports/` directory (auto-created). HTML reports auto-open in browser when using the GUI.

## For Authorized Security Research Use Only
