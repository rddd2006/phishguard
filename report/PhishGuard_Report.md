# PhishGuard: An ML-Powered Phishing URL Detection System with Cyber Threat Intelligence Integration

---

## 1. Introduction

PhishGuard is a full-stack defensive cybersecurity platform that combines statistical machine learning with live cyber threat intelligence (CTI) to detect phishing and malicious URLs in real time. It provides browser-level protection for end users and structured forensic reports for security analysts.

---

## 2. Problem Statement

Phishing remains one of the most prevalent vectors in cybercrime. Attackers register new domains daily, exploit URL shorteners, abuse brand impersonation, and use obfuscation techniques to evade blocklists. Traditional signature-based approaches lag behind novel campaigns. PhishGuard addresses this with a hybrid approach: lexical ML features that catch new, unseen domains combined with live CTI to catch known threats.

---

## 3. Architecture

```
Chrome Extension
      │
      ▼
FastAPI Backend ──── ML Model Artifacts (joblib)
      │
      ├── URL Normalization / Feature Extraction (phishguard_core)
      ├── CTI Integrations (URLhaus, VirusTotal)
      ├── DNS / WHOIS Analysis
      ├── Typosquatting Detection
      ├── Risk Scoring Engine
      └── SQLite Database
            │
            ▼
      React Analyst Dashboard
```

The backend is stateless except for the SQLite database. All enrichment results are cached to avoid rate-limit issues and reduce latency.

---

## 4. Dataset Sources

| Source       | Type        | Notes |
|--------------|-------------|-------|
| PhishTank    | Phishing URLs | Community-verified phishing submissions |
| URLhaus      | Malware/Phishing | abuse.ch dataset, CSV export |
| Tranco Top 1M | Legitimate | Ranked legitimate domains |
| ISCX URL 2016 | Mixed | Labeled benchmark dataset |

**Class balance:** The pipeline supports stratified splitting and handles class imbalance via `class_weight='balanced'` (sklearn) or `scale_pos_weight` (XGBoost).

---

## 5. Data Preprocessing

- Duplicate URL removal
- Malformed URL filtering
- URL normalization (lowercasing, scheme injection, IDNA decoding)
- Stratified train/test split (80/20)
- Domain-level split preferred to avoid data leakage

---

## 6. Feature Engineering

PhishGuard extracts 34 lexical and structural features from each URL. All features are computed from the URL string alone — no live requests are made during feature extraction.

Key feature groups:
- **Length features**: URL, hostname, path, query length
- **Character counts**: dots, hyphens, slashes, `@`, `%`, digits
- **Ratio features**: digit ratio, letter ratio, special character ratio
- **Entropy**: Shannon entropy of the hostname (detects DGA-like strings)
- **Protocol**: HTTPS vs HTTP, IP hostname, port presence
- **Structural**: subdomain depth, TLD length, path depth, query param count
- **Obfuscation**: punycode, percent-encoding rounds, double-slash redirects
- **Keyword/brand signals**: suspicious keyword count, URL shortener, brand token in non-brand domain

Feature extraction is implemented once in `phishguard_core/features.py` and shared between training and inference to prevent train/serve skew.

---

## 7. ML Model Selection

Three models were trained and compared:

| Model               | F1    | Recall | ROC-AUC | Speed |
|---------------------|-------|--------|---------|-------|
| Logistic Regression | —     | —      | —       | Fast  |
| Random Forest       | —     | —      | —       | Fast  |
| XGBoost             | —     | —      | —       | Fast  |

> Metrics are populated by running `python ml/train.py`. Placeholder values shown above.

XGBoost is the recommended final model due to its handling of feature interactions and superior performance on tabular data with mixed numerical features.

---

## 8. Backend API Design

All routes are versioned under `/api/v1`. Key endpoints:

| Method | Route | Description |
|--------|-------|-------------|
| `GET`  | `/health` | Service health check |
| `POST` | `/scans` | Submit URL for scanning |
| `GET`  | `/scans` | List scan history |
| `GET`  | `/scans/{id}` | Get full scan detail |
| `GET`  | `/stats` | Dashboard statistics |
| `GET`  | `/reports/{id}` | Threat report |
| `GET`  | `/reports/{id}/download` | Export report (JSON/CSV) |

---

## 9. CTI Integrations

### URLhaus (abuse.ch)
- Free, no API key required
- Queries by URL and by host/domain
- Results cached for 1 hour

### VirusTotal (v3 API)
- Requires API key (free tier available)
- Disabled automatically if key is absent
- Results cached for 12 hours

---

## 10. DNS and WHOIS Forensics

**DNS** (via `dnspython`): Queries A, AAAA, MX, NS records with a 2-second timeout. DNS resolution failure is a scoring signal.

**WHOIS** (via `python-whois`): Extracts creation/expiration dates, registrar, and name servers. Domain age is a key risk factor:
- < 7 days → +15 points
- < 30 days → +10 points
- < 180 days → +5 points

---

## 11. Typosquatting Detection

Implemented in `phishguard_core/typo.py` using:
- **Levenshtein distance** (via `rapidfuzz`)
- **Homoglyph normalization** (0→o, 1→l/i, 3→e, etc.)
- **Similarity ratio**
- **Brand token in domain** (e.g. `paypal-login.evil.com`)

Brands are loaded from `data/brands/brands.json` (26 brands included by default).

---

## 12. Risk Scoring Engine

Final risk score (0–100) is computed by `scoring_service.py`:

| Signal | Max Points |
|--------|-----------|
| ML phishing probability | 60 |
| URLhaus hit | +35 |
| VirusTotal ≥5 engines | +35 |
| Domain age < 7 days | +15 |
| Typosquatting detected | +15 |
| Heavy URL obfuscation | +10 |
| IP as hostname | +10 |
| URL shortener | +8 |
| ≥3 suspicious keywords | +5 |

Verdict thresholds: **0–39** Benign · **40–69** Suspicious · **70–100** Malicious

Override rules ensure confirmed CTI hits force appropriate verdict floors.

---

## 13. Browser Extension

Manifest V3 Chrome extension that:
1. Detects active tab URL on navigation complete
2. POSTs to backend `/api/v1/scans` (fast path, no live CTI)
3. Displays badge with risk score and color coding
4. Shows verdict, score, and top 3 reasons in popup
5. Redirects to a warning page for malicious URLs

---

## 14. Analyst Dashboard

React + Vite + Tailwind CSS + Recharts dashboard providing:
- Scan submission with instant verdict
- Stats: total, benign, suspicious, malicious counts
- Risk distribution pie chart
- Scans over time line chart
- Top flagged domains bar chart
- Full history table with filters (verdict, domain)
- Detailed scan view with risk gauge, evidence, IoCs
- JSON and CSV report export

---

## 15. Performance

Fast scan target: **< 500ms** (local, no live CTI)

Achieved via:
- In-memory ML inference (XGBoost, <10ms typical)
- Database-backed cache for CTI results
- Async HTTP for parallel CTI lookups

---

## 16. Security and Privacy

- API keys are **never** sent to the frontend or extension
- Chrome extension only sends the active tab URL, nothing else
- CORS is restricted to known origins in production
- Submitted URLs are treated as untrusted input throughout
- No live HTTP GET requests to scanned URLs (passive analysis only)

---

## 17. Limitations

- Lexical features only — cannot analyze page content
- Model performance degrades as attackers learn the feature space
- WHOIS data is not always available for all TLDs
- URLhaus and VirusTotal require internet access for live enrichment
- No authentication on the API (add API keys for production)

---

## 18. Future Work

- SHAP-based model explanations for analyst transparency
- Redis cache for horizontal scaling
- Celery background workers for async enrichment
- PDF threat report export
- User feedback loop for false positive correction
- MITRE ATT&CK mapping in reports
- Page content analysis (with strict privacy controls)
- SIEM export format (CEF/LEEF)

---

## 19. Conclusion

PhishGuard demonstrates an end-to-end defensive platform that bridges the gap between static blocklists and real-time threat analysis. By combining ML-based URL classification with live CTI enrichment, DNS forensics, WHOIS analysis, and brand impersonation detection, it provides layered protection suitable for both individual users (via the browser extension) and security analysts (via the dashboard and structured threat reports).
