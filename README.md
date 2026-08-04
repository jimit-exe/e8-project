# E8 Audit — Essential Eight Compliance Platform

A Python/Flask application that assesses a system's compliance against the
**Australian Signals Directorate (ASD) Essential Eight** and manages the work
of getting compliant. It covers **all eight** mitigation strategies, calculates
**Maturity Levels (ML0–ML3)**, tracks every finding as a remediation task, keeps
a full **scan history**, and exports board-ready **PDF / HTML / CSV / JSON**.

> Ships with realistic **demo data** so you can explore the whole product with
> `python app.py` — no target system or agent required.

---

## Why it's useful

Most "E8 checkers" score you once and stop. E8 Audit is built to be *run
repeatedly by an MSP or internal IT team*:

- **All 8 controls**, grouped by the three ASD objectives.
- **Maturity trend over time** — every scan is stored and charted.
- **Remediation register (POA&M)** — findings become trackable tasks with an
  owner, due date, status and notes. Re-scans reconcile automatically: fixed
  issues auto-resolve, regressions re-open, and your manual notes are preserved.
- **Runtime settings** — org name, admin whitelist, thresholds and theme are
  editable in the UI (stored in SQLite), no redeploy needed.
- **Asset inventory** to record what's in scope.
- **Light / dark theme**, responsive sidebar layout, toast notifications.

---

## The eight controls

| # | Control | Module | What it checks |
|---|---|---|---|
| 1 | **Patch Applications** | `patch_assessment` | Installed software → NIST NVD CVE lookup |
| 2 | **Patch Operating Systems** | `os_patching` | OS support status, missing/critical patches across a fleet |
| 3 | **Multi-factor Authentication** | `mfa_auth` | MFA coverage/enforcement & factor strength per service |
| 4 | **Restrict Admin Privileges** | `admin_audit` | Admin accounts vs whitelist, stale/default accounts |
| 5 | **Application Control** | `app_control` | AppLocker/WDAC coverage, enforcement vs audit, block rules |
| 6 | **Restrict Office Macros** | `macro_hardening` | VBAWarnings, internet-macro blocking, trusted locations |
| 7 | **User Application Hardening** | `user_hardening` | Browser/Office/PDF hardening, PowerShell & cmd-line logging |
| 8 | **Regular Backups** | `backup_status` | Backup recency, restore points, failures |

The **overall maturity level is the minimum** across all eight controls, per the
ASD methodology — your weakest control sets your score.

---

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python app.py            # demo mode (default)
# open http://localhost:5000   (macOS: http://localhost:5001)
```

> **macOS note:** port 5000 is reserved by the AirPlay Receiver, so the app
> defaults to **5001** on macOS. Override any platform with `PORT=8080 python app.py`.
> (You can also free 5000 via System Settings › General › AirDrop & Handoff ›
> AirPlay Receiver → Off.)

---

## Demo vs Live mode

Controlled by the `E8_MODE` environment variable (`demo` default, or `live`).

- **Demo** — uses the datasets in `data/mock/`. Safe anywhere.
- **Live** — performs real host checks where possible:
  - *Windows*: registry (installed software, Office macro & hardening keys),
    `net localgroup`/`net user`, AppLocker via PowerShell, Windows Event Log &
    `vssadmin` for backups.
  - *Linux*: `dpkg`/`rpm`, `/etc/group` & `/etc/sudoers`, `apt` for OS patches,
    syslog/borg/duplicity for backups, LibreOffice macro config.
  - *macOS*: installed `.app` bundles + Homebrew for app patching, `dscl` for the
    `admin` group, `softwareupdate`/`sw_vers` for OS patches, Time Machine
    (`tmutil`) for backups, Gatekeeper/SIP (`spctl`/`csrutil`) for application
    control, and FileVault/firewall/Gatekeeper/SIP for user-application
    hardening. Office macros use the LibreOffice config if present. *(Reading
    Time Machine history needs Full Disk Access for the terminal running the
    app.)*
  - **Auto-degradation**: any check that can't run (wrong OS, missing perms)
    falls back to demo data for that module and logs a warning — the app never
    crashes. MFA and fleet-wide OS/app-control views require an IdP / management
    plane, so those illustrate the intended output using demo data.

---

## Screens

- **Dashboard** — overall ML ring + compliance %, open-findings KPI, maturity
  trend chart, all 8 controls as cards grouped by ASD objective, maturity radar,
  application-CVE donut, and a sortable findings table.
- **Remediation** — filterable POA&M register with inline status/owner/due-date
  editing and CSV export.
- **Scan History** — every scan with a trend chart; click through to view any
  historical snapshot.
- **Asset Inventory** — record systems in scope.
- **Settings** — org, whitelist, thresholds, theme.
- **Control detail pages** — one per control, with a per-control maturity level
  and specific recommendations to reach the next level.

---

## Configuration

Environment variables (or `.env`) provide startup defaults; the **Settings page**
overrides most of them at runtime (stored in SQLite).

| Variable | Default | Description |
|---|---|---|
| `E8_MODE` | `demo` | `live` or `demo` |
| `HOST` | `127.0.0.1` | Address the web server binds to |
| `PORT` | `5000` (`5001` on macOS) | Web server port |
| `NVD_API_KEY` | *(empty)* | NIST NVD key for higher rate limits |
| `SECRET_KEY` | `e8-audit-dev-secret` | Flask session secret |
| `ORG_NAME` | `Organisation` | Organisation name on reports |
| `ADMIN_WHITELIST` | `Administrator,sysadmin,it_admin` | Approved admin accounts |
| `RESTORE_TESTED_DAYS` | `90` | Restore-test window for backups |
| `DB_PATH` | `data/e8_audit.db` | SQLite database location |
| `LOG_LEVEL` | `INFO` | Python logging level |

---

## API & exports

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/scan` | Run a fresh scan of all 8 controls |
| GET | `/api/results` | Latest results + maturity + findings |
| GET | `/api/results/<module>` | Single control result |
| GET | `/api/trend` | Maturity/score history for charts |
| GET | `/api/remediation` | Remediation register + stats |
| GET | `/report/html`, `/report/pdf` | Full compliance report |
| GET | `/export/findings.csv` | Findings as CSV |
| GET | `/export/remediation.csv` | Remediation register as CSV |
| GET | `/export/scan.json` | Full scan as JSON |

---

## Project structure

```
e8-project/
├── app.py                  # Flask app: routes, scan orchestration
├── config.py               # Env/config defaults
├── db.py                   # SQLite: scans, remediation, settings, assets
├── settings.py             # Runtime settings (DB over env defaults)
├── modules/                # One module per Essential Eight control (8) + scoring
├── reports/generator.py    # HTML + PDF report generation
├── data/mock/              # Demo datasets for all 8 controls
├── templates/              # Dashboard, controls, remediation, history, settings…
├── static/                 # CSS design system + Chart.js helpers
└── tests/                  # pytest suite (modules, scoring, db, routes)
```

---

## Tests

```bash
pytest -q        # 42 tests: modules, scoring, persistence, routes
```

Each test run uses an isolated temporary database and forces demo mode.

---

## Maturity rubric (summary)

| Level | Meaning |
|---|---|
| **ML0** | Control not effectively implemented |
| **ML1** | Baseline mitigations in place |
| **ML2** | Strengthened / broader coverage |
| **ML3** | Comprehensive, verifiable, automated |

Per-control rubrics live in `modules/scoring.py`, and each control's detail page
shows exactly what's needed to reach the next level.

---

*Not affiliated with or endorsed by the ASD. Assessment results are indicative
and should be validated by a qualified security professional.*
