# 🛡️ Web Threat Detection — SQL Injection IDS

A small Flask application that detects, classifies, logs, and explains SQL injection attempts in real time, with a dashboard for monitoring attacks.

> ⚠️ **Educational project.** The `/compare` page deliberately contains a *vulnerable* query (string concatenation) next to a *safe* one (parameterized) so the difference can be demonstrated. Never deploy this publicly.

## Features

- **Rule-based SQLi detection** across 6 categories (auth bypass, comment injection, UNION, DDL, data extraction, blind) with severity levels (MEDIUM → CRITICAL)
- **Attack explanations** — each blocked payload shows what the attacker tried, how it works, and how to fix it
- **Brute-force protection** — IPs are blocked for 5 minutes after 5 attempts
- **Vulnerable vs. safe comparison** — side-by-side demo of string concatenation vs. parameterized queries
- **Monitoring dashboard** — attack stats by type, severity, page, and top offending IPs
- **CSV export** of the attack log and a JSON stats endpoint (`/api/stats`)
- **CSRF protection** on all forms (Flask-WTF)

## Screenshots

<!-- Add screenshots to a /screenshots folder, then uncomment: -->
<!-- ![Login](screenshots/login.png) -->
<!-- ![Dashboard](screenshots/dashboard.png) -->
<!-- ![Compare](screenshots/compare.png) -->

## Tech stack

Python 3 · Flask · SQLite · Flask-WTF · Jinja2 · HTML/CSS

## Getting started

```bash
git clone https://github.com/gunnjanthakre/web-threat-detection.git
cd web-threat-detection

python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

flask --app app run
```

Open http://127.0.0.1:5000. The SQLite database is created automatically on first run.

## Try it

| Page | Try this input | Expected result |
|------|----------------|-----------------|
| `/` (login) | `admin' --` | Blocked — Comment Injection (HIGH) |
| `/` (login) | `' OR 1=1` | Blocked — Authentication Bypass (CRITICAL) |
| `/search` | `x' UNION SELECT username,password FROM users--` | Blocked — UNION Attack (CRITICAL) |
| `/compare` | `admin' --` | Vulnerable query succeeds, safe query fails |
| `/dashboard` | — | View logged attacks and stats |

## Project structure

```
├── app.py          # Routes, vulnerable/safe query demo, attack explanations
├── detector.py     # Pattern-based SQLi detection engine
├── database.py     # SQLite schema, logging, stats, CSV export
└── templates/      # Jinja2 templates (login, search, compare, dashboard)
```

## How detection works

`detector.detect()` lowercases the input and matches it against keyword patterns grouped by attack type. The first match returns the attack type, matched keyword, and severity. Matches are logged to SQLite and surfaced on the dashboard.

## Limitations & future work

- Keyword matching is easy to evade (encoding, case/whitespace tricks) and can false-positive on benign input such as `C#` — a regex/normalization layer or ML classifier would improve this
- Add authentication to `/dashboard` and `/export`
- Persist `SECRET_KEY` via environment variable
- Rate limiting is per-IP and DB-backed; Redis would scale better
- Add unit tests for `detector.py`
- Dockerize

## License

MIT
