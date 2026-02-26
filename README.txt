# Phishing Link Checker (Streamlit)

Web app that checks a URL for common phishing indicators and returns a risk level (LOW / MEDIUM / HIGH).  
Educational project for cybersecurity portfolio.

## Features
- URL analysis with heuristic rules (HTTPS, '@' symbol, IP host, long URL, hyphens, subdomains, suspicious TLD, shorteners, keywords)
- Settings: enable/disable rules, thresholds
- Report export (TXT)
- Local history dashboard + CSV export

## Tech Stack
- Python
- Streamlit
- pandas
- tldextract

## Run locally

### 1) Create and activate virtual environment (recommended)

Windows (PowerShell):
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1