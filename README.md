# 🛡 PhishGuard

**PhishGuard** is a hybrid phishing detection platform that combines machine learning with live cyber threat intelligence to detect suspicious and newly created phishing URLs in real time. It provides browser-level protection for users and structured forensic reports for security analysts.

---

## Features

- **ML URL Classifier** — XGBoost model trained on 34 lexical/structural features
- **URL Normalization & Obfuscation Decoding** — punycode, percent-encoding, IDNA
- **Live CTI Integration** — URLhaus and VirusTotal (optional)
- **DNS & WHOIS Forensics** — domain age, resolution, nameserver analysis
- **Typosquatting Detection** — Levenshtein distance, homoglyphs, brand abuse patterns
- **Risk Scoring Engine** — 0–100 score with verdict (benign / suspicious / malicious)
- **Analyst Dashboard** — React + Recharts with scan history, charts, and report export
- **Chrome Extension** — Manifest V3, real-time badge, malicious URL warning
- **Structured Threat Reports** — IoCs, evidence, recommended actions, JSON/CSV export

---

## Architecture

```
Chrome Extension
      │
      ▼
FastAPI Backend ──── ML Model (joblib)
      │
      ├── phishguard_core (shared URL analysis)
      │     ├── normalization.py
      │     ├── features.py
      │     ├── entropy.py
      │     └── typo.py
      │
      ├── Services
      │     ├── URLhaus CTI
      │     ├── VirusTotal CTI
      │     ├── DNS (dnspython)
      │     ├── WHOIS (python-whois)
      │     ├── Risk Scoring
      │     └── Report Generation
      │
      └── SQLite Database
            │
            ▼
      React Analyst Dashboard
```

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| ML | Python, scikit-learn, XGBoost, joblib, pandas |
| Backend | FastAPI, Uvicorn, SQLAlchemy, Pydantic, httpx |
| Database | SQLite (dev) / PostgreSQL (prod) |
| CTI | URLhaus API, VirusTotal API v3 |
| DNS/WHOIS | dnspython, python-whois |
| Dashboard | React 18, Vite, Tailwind CSS, Recharts, React Router |
| Extension | Chrome Manifest V3, Vanilla JS |

---

## Quick Start

### Prerequisites

- Python 3.11+
- Node.js 18+
- pip

### 1. Clone and Setup

```bash
git clone https://github.com/yourname/phishguard.git
cd phishguard
make setup
```

This creates a `.venv`, installs Python dependencies, and runs `npm install` for the dashboard.

### 2. Configure Environment

```bash
cp .env.example .env
# Edit .env — set VIRUSTOTAL_API_KEY if you have one (optional)
```

### 3. Train the ML Model

```bash
make train
```

`make train` now does the following automatically:
- Uses real datasets from `data/raw/` first, if present
- Falls back to the repo sample datasets in `data/sample/`
- Balances phishing vs legitimate URLs before training
- Saves model artifacts to `backend/app/artifacts/`

Supported raw dataset names include:
- `data/raw/verified_online.csv` for phishing URLs
- `data/raw/top-1m.csv` or `data/raw/top-1m.csv/top-1m.csv` for Tranco-style legitimate domains
- `data/raw/phishing.csv`, `data/raw/legitimate.csv`, and similar `url`/`label` CSVs

Example copy flow from your local machine:

```bash
cp /mnt/c/Users/Riddhith/Downloads/verified_online.csv data/raw/
cp -r /mnt/c/Users/Riddhith/Downloads/top-1m.csv data/raw/
make train
```

If you want to point at explicit files instead of using autodetection:

```bash
python ml/train.py \
  --phishing data/raw/phishing_urls.csv \
  --legit    data/raw/legitimate_urls.csv
```

### 4. Start the Backend

```bash
make backend
# API running at http://localhost:8000
# Docs at http://localhost:8000/docs
```

### 5. Start the Dashboard

```bash
make dashboard
# Dashboard at http://localhost:5173
```

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | `sqlite:///./backend/phishguard.db` | Database connection string |
| `CORS_ORIGINS` | `http://localhost:5173,...` | Allowed CORS origins |
| `URLHAUS_ENABLED` | `true` | Enable URLhaus CTI lookups |
| `VIRUSTOTAL_ENABLED` | `false` | Enable VirusTotal lookups |
| `VIRUSTOTAL_API_KEY` | `` | VirusTotal API key (never commit) |
| `VITE_API_BASE_URL` | `http://localhost:8000/api/v1` | Backend URL for the dashboard |

---

## API Reference

### Health Check
```http
GET /api/v1/health
```

### Scan a URL
```http
POST /api/v1/scans
Content-Type: application/json

{
  "url": "https://paypa1-login.example.com/verify",
  "include_live_cti": true
}
```

Response:
```json
{
  "scan_id": "9e92cdd3-...",
  "verdict": "malicious",
  "final_risk_score": 91,
  "ml_score": 0.94,
  "reasons": ["High ML phishing probability", "Typosquatting detected for PayPal"],
  "summary": { "typosquatting_detected": true, "domain_age_days": 3 }
}
```

### List Scan History
```http
GET /api/v1/scans?limit=50&verdict=malicious&domain=paypal
```

### Get Threat Report
```http
GET /api/v1/reports/{scan_id}
GET /api/v1/reports/{scan_id}/download?format=json
GET /api/v1/reports/{scan_id}/download?format=csv
```

### Dashboard Stats
```http
GET /api/v1/stats
```

Full interactive docs available at `http://localhost:8000/docs` when the backend is running.

---

## Loading the Chrome Extension

1. Open Chrome and go to `chrome://extensions/`
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked**
4. Select the `extension/` folder from this repository
5. The PhishGuard icon will appear in your toolbar
6. Make sure the backend is running on `http://localhost:8000`

The extension will automatically scan each page you visit and show a badge with the risk score.

---

## Running Tests

```bash
make test
```

Tests cover:
- URL normalization edge cases
- Feature extraction correctness
- Risk scoring logic
- Typosquatting detection accuracy

External APIs (URLhaus, VirusTotal, DNS, WHOIS) are mocked in tests.

---

## Project Structure

```
phishguard/
├── phishguard_core/        # Shared URL analysis (used by ML + backend)
│   ├── normalization.py    # URL parsing, decoding, IDNA
│   ├── features.py         # 34-feature extraction (single source of truth)
│   ├── entropy.py          # Shannon entropy
│   └── typo.py             # Typosquatting detection
├── ml/
│   └── train.py            # ML training pipeline (LR, RF, XGBoost)
├── backend/
│   └── app/
│       ├── main.py         # FastAPI application
│       ├── api/v1/         # Route handlers
│       ├── db/             # SQLAlchemy models + CRUD
│       ├── services/       # Scan, CTI, DNS, WHOIS, scoring, reporting
│       ├── artifacts/      # Model files (generated by make train)
│       └── tests/          # pytest test suite
├── dashboard/              # React + Vite + Tailwind analyst dashboard
├── extension/              # Chrome Manifest V3 extension
├── data/
│   ├── sample/             # Small demo datasets
│   └── brands/             # Brand list for typosquatting detection
└── report/                 # Project report (Markdown)
```

---

## Adding Real Training Data

For production-quality detection, replace the sample data with real datasets:

| Dataset | Source |
|---------|--------|
| PhishTank | https://www.phishtank.com/developer_info.php |
| URLhaus CSV | https://urlhaus.abuse.ch/downloads/ |
| Tranco Top 1M | https://tranco-list.eu/ |
| ISCX URL 2016 | https://www.unb.ca/cic/datasets/url-2016.html |

Place CSVs in `data/raw/` (excluded from git by `.gitignore`) and run:
```bash
python ml/train.py --phishing data/raw/verified_online.csv --legit data/raw/top-1m.csv
```

---

## Ethical Use Disclaimer

PhishGuard is built **exclusively for defensive security purposes**. It is intended for:
- Protecting users from phishing attacks
- Helping security analysts investigate suspicious URLs
- Research and education in URL analysis techniques

This tool **must not** be used to:
- Generate phishing pages or campaigns
- Collect credentials
- Bypass security controls
- Conduct any offensive or unauthorized security testing

Use responsibly and in compliance with all applicable laws and terms of service.

---

## Limitations

- Lexical features only — does not crawl or analyze page content
- ML model accuracy depends on dataset quality and recency
- WHOIS data varies by TLD and registrar
- URLhaus and VirusTotal require internet connectivity
- No authentication on the API by default (add before deploying publicly)

---

## License

MIT — see `LICENSE` file. For educational and defensive use.
