# E8 Audit — Essential Eight Compliance Checker

A Python Flask application that assesses your system's compliance against the **Australian Signals Directorate (ASD) Essential Eight** security controls and calculates maturity levels (ML0–ML3).

## What It Does

E8 Audit evaluates four core Essential Eight controls:

| Module | What It Checks |
|---|---|
| **Patch Applications** | Enumerates installed software and queries the NIST NVD API for known CVEs |
| **Office Macro Hardening** | Reads Office/LibreOffice macro security settings from the registry or config files |
| **Admin Privilege Audit** | Enumerates admin accounts, checks against a whitelist, flags stale/default accounts |
| **Backup Status** | Queries OS event logs and backup tool logs for recent backup activity |

For each control, the tool:
- Runs live system checks (or uses demo data)
- Calculates a **Maturity Level (ML0–ML3)** per the ASD methodology
- Generates specific **recommendations** to reach the next maturity level
- Produces an **overall maturity level** (the minimum across all controls)

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run in demo mode (default — uses mock data)
python app.py

# Open http://localhost:5000
```

## Demo Mode vs Live Mode

The app supports two modes, controlled by the `E8_MODE` environment variable:

### Demo Mode (`E8_MODE=demo`)
Uses mock data from `/data/mock/`. Safe to run anywhere — no system access needed. This is the default.

### Live Mode (`E8_MODE=live`)
Performs real system checks:

- **Windows**: Reads the registry for installed software and Office settings, runs `net localgroup`/`net user` for admin auditing, queries Windows Event Log for backups
- **Linux**: Parses `dpkg -l` or `rpm -qa` for packages, reads `/etc/group` and `/etc/sudoers` for admins, checks syslog for backup tool entries, reads LibreOffice config

**Auto-degradation**: If a live check fails (wrong OS, missing permissions, command not found), that specific module falls back to demo mode automatically. The app never crashes — it logs a warning and continues.

```bash
# Run in live mode
E8_MODE=live python app.py

# Or set in .env file
echo "E8_MODE=live" > .env
```

## NVD API Key (Optional)

The Patch Assessment module queries the [NIST National Vulnerability Database](https://nvd.nist.gov/developers/request-an-api-key). Without an API key, you're limited to 5 requests per 30 seconds. With a key, the limit increases to 50 requests per 30 seconds.

```bash
# Set your NVD API key
NVD_API_KEY=your-key-here
```

NVD responses are cached locally in `/cache/` with a 24-hour TTL to avoid repeated API calls.

## Configuration

All configuration is via environment variables (or a `.env` file):

| Variable | Default | Description |
|---|---|---|
| `E8_MODE` | `demo` | `live` or `demo` |
| `NVD_API_KEY` | *(empty)* | NIST NVD API key for higher rate limits |
| `SECRET_KEY` | `e8-audit-dev-secret` | Flask session secret |
| `ADMIN_WHITELIST` | `Administrator,sysadmin,it_admin` | Comma-separated list of approved admin accounts |
| `ORG_NAME` | `Organisation` | Organisation name shown on reports |
| `LOG_LEVEL` | `INFO` | Python logging level |
| `RESTORE_TESTED_DAYS` | `90` | Days threshold for restore test compliance |

The admin whitelist can also be configured via `data/admin_whitelist.json`.

## Dashboard Features

- **Status banner** showing overall maturity level, last scan time, and mode (LIVE/DEMO)
- **Radar/spider chart** with the 4 controls on each axis, plotting maturity levels (0–3)
- **Module score cards** with maturity level badges
- **Findings table** — sortable by severity, showing module, description, current/expected state, and recommendations
- **Run Scan** button — triggers a fresh scan via AJAX
- **Export Report** button — downloads a styled HTML report with cover page

## Reports

- **HTML Report** (`/report/html` or `/api/report`) — styled report with cover page, maturity levels, per-control details, findings, and recommendations
- **PDF Report** (`/report/pdf`) — printable PDF with the same content

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/results` | Get all module results with maturity scores |
| GET | `/api/results/<module>` | Get results for a specific module |
| POST | `/api/scan` | Trigger a fresh scan and return results |
| GET | `/api/report` | Download the HTML compliance report |

## Project Structure

```
e8-project/
├── app.py                  # Flask app entry point
├── config.py               # Configuration and env vars
├── requirements.txt
├── .env                    # Local config (not committed)
├── data/
│   ├── admin_whitelist.json
│   └── mock/               # Demo mode data
│       ├── patches.json
│       ├── macros.json
│       ├── admins.json
│       └── backups.json
├── modules/
│   ├── patch_assessment.py # Patch Applications (E8 control)
│   ├── macro_hardening.py  # Office Macro Hardening (E8 control)
│   ├── admin_audit.py      # Admin Privilege Audit (E8 control)
│   ├── backup_status.py    # Backup Status (E8 control)
│   └── scoring.py          # Maturity level calculation engine
├── reports/
│   └── generator.py        # HTML and PDF report generation
├── static/
│   ├── css/style.css
│   └── js/dashboard.js
├── templates/
│   ├── base.html
│   ├── dashboard.html
│   ├── modules/            # Per-module detail pages
│   └── report/             # Report templates
└── cache/                  # NVD API response cache (auto-created)
```

## Maturity Level Rubrics

| Level | Patch Applications | Macro Hardening | Admin Privileges | Backups |
|---|---|---|---|---|
| **ML0** | Critical CVEs unpatched | Macros enabled | Unexpected admins | No backups detected |
| **ML1** | Only Medium/Low unpatched | Disabled with notification | All whitelisted, stale exist | Backups >48h old |
| **ML2** | All patched within 1 month | Signed only + internet blocked | No stale/default accounts | Daily backups |
| **ML3** | All patched within 48h | ML2 + restricted trusted locations | ML2 + expiring passwords | Daily + restore tested |

The overall maturity level is the **minimum** across all four controls (per ASD methodology).
