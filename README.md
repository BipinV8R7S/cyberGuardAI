# CyberGuard AI

CyberGuard AI is a cybersecurity and fraud risk intelligence platform scaffolded for HackTron. It includes a Node.js backend API with threat intelligence endpoints and a React/Vite dashboard to display incident risk scores and fraud indicators.

## Structure

- `backend/`: Express API server for threat intelligence and risk scoring.
- `frontend/`: Vite + React web UI for CyberGuard intelligence visualization.

## Get started

Requires Node.js 22.12+ (and Python 3.10+ for the ML scripts).

1. `git clone https://github.com/BipinV8R7S/cyberGuardAI.git`
2. `cd cyberGuardAI`
3. `npm run install:all`
4. `npm run dev`

A demo account is seeded on first run (development only):

- Email: `user@example.com`
- Password: `CyberGuard!2026` (override with `DEMO_PASSWORD`)

Account state is persisted to `backend/data/db.json`.

## Features

All dashboard panels are backed by working API endpoints — nothing is faked.

- **Security console** — real account security flows:
  - Account creation and sign-in with scrypt-hashed passwords
  - Password reset via a single-use, 15-minute code (emailed, or printed to the console in dev)
  - TOTP multi-factor auth (RFC 6238) with a QR code for authenticator apps
  - Temporary account lock, and automatic lock after 5 failed sign-ins
  - Per-account activity log
- **Fraud transaction scanner** — scores a transaction with the trained ML models (Random Forest, XGBoost, Isolation Forest) and returns a block/review/approve verdict.
- **Cyber forensics (spyware IOC scan + incident response)** — scans device logs for **indicators of compromise** of mercenary spyware (Pegasus, Predator), then, if a device is compromised, **traces the attack back** (reconstructs a timeline, estimates confidence and first/last-seen, and infers the likely delivery vector) and produces a phased **Contain → Eradicate → Recover → Harden** response plan to remove the spyware and defend against re-infection. This is entirely defensive: it matches public IOCs published by Amnesty International's Security Lab and the Citizen Lab — the same kind of data the open-source [Mobile Verification Toolkit (MVT)](https://github.com/mvt-project/mvt) uses — and the remediation steps follow published guidance (Apple Lockdown Mode, Amnesty/Citizen Lab, CISA). It contains no spyware or exploit code and never acts against any other system.
- **Threat intelligence** — list, report and resolve threats, with a live overall risk score.

### API endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/threat-intel` | Active threats, highest risk first |
| GET | `/api/threat-intel/risk-score` | Overall risk score and summary |
| POST | `/api/threat-intel` | Report a threat |
| POST | `/api/threat-intel/:id/resolve` | Resolve a threat |
| POST | `/api/accounts` | Create an account |
| GET | `/api/accounts/status` | Account status |
| POST | `/api/accounts/login` | Sign in (password + MFA) |
| POST | `/api/accounts/reset-password` | Request a reset code |
| POST | `/api/accounts/reset-password/confirm` | Set a new password |
| POST | `/api/accounts/mfa/setup` · `/mfa/verify` · `/mfa/disable` | Manage MFA |
| POST | `/api/accounts/lock` | Lock/unlock temporarily |
| GET | `/api/accounts/recent-activity` | Activity log |
| POST | `/api/fraud/score` | Score a transaction with the ML models |
| GET | `/api/forensics/iocs` | Spyware IOC catalogue |
| POST | `/api/forensics/scan` | Scan device logs for IOCs |
| POST | `/api/forensics/report` | Full incident report: trace-back timeline, delivery vector and a remediation plan |

### Testing

- Backend: `npm --prefix backend test` (Node's built-in test runner)
- Python ML: `pytest`

### Optional configuration

- `DATABASE_URL` — PostgreSQL connection string. When set, accounts, activity and threats are stored in Postgres and **persist across restarts and across instances**. When unset, the app falls back to the file/in-memory store below.
- `DATABASE_SSL` — set to `disable` to connect to Postgres without TLS (e.g. a local container). Any other value (or unset) uses SSL with `rejectUnauthorized: false`, which suits most managed Postgres providers.
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM` — send real reset emails (otherwise codes are logged to the console in dev).
- `DATA_FILE` — path to the JSON data store (used only when `DATABASE_URL` is not set).
- `PYTHON` — Python executable used to run the fraud model (default `python3`).

### Persistence

Set `DATABASE_URL` to point at any PostgreSQL database and the backend creates
its tables and seeds the demo threats on first start:

```bash
export DATABASE_URL="postgres://user:pass@host:5432/cyberguard"
npm --prefix backend start
```

Without `DATABASE_URL` the backend uses a JSON file (or memory) store, which is
fine for local demos but resets on cold start.

## HackTron focus

Use this scaffold as the base for CyberGuard AI. Add ML models, additional threat feeds, user authentication, and fraud detection rules for your HackTron entry.

## Machine Learning Models

### Fraud Detection

Algorithms:

- Isolation Forest
- XGBoost
- Random Forest

Detect:

- Abnormal transactions
- Unusual spending

## Google Cloud Components

### BigQuery

Store:

- Logs
- Alerts
- Risk scores

### Cloud Storage

Store raw data.

### Gemini Enterprise Agent Platform

Natural language investigation.

### Looker

Security dashboards.

## NVIDIA Components

### RAPIDS cuDF

Accelerate:

- Log analysis
- Feature engineering

### Spark RAPIDS

Accelerate:

- Large-scale processing

### NVIDIA GPUs

Train fraud detection models faster.
