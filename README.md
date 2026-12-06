# PhishLens X

**Explainable Phishing Investigation and URL Forensics Platform**

PhishLens X is a web-based URL investigation platform designed to identify suspicious URL characteristics, investigate domain infrastructure, detect potential brand impersonation, and present technical findings through an explainable risk assessment.

The platform combines a React-based investigation dashboard with a Python FastAPI backend and multiple analysis modules.

## Key Features

### URL Analysis
- URL structure and hostname analysis
- Detection of suspicious URL characteristics
- IP-based URL identification
- Suspicious keyword analysis
- Detection of potentially misleading `@` symbols

### Redirect Analysis
- Redirect chain investigation
- Redirect count analysis
- Redirect loop detection
- Final destination reporting

### Unicode and Homograph Detection
- Unicode domain analysis
- Punycode representation
- Confusable character identification
- Mixed-script detection

### Brand Impersonation Detection
- Similarity-based brand matching
- Edit-distance analysis
- Identification of possible brand impersonation
- Explainable matching findings

### DNS and Infrastructure Intelligence
- DNS record analysis
- IP address investigation
- ASN information lookup
- Reverse DNS information
- SPF and DMARC record inspection

### Domain Registration Analysis
- Registrar information
- Domain creation and expiration details
- Domain age analysis
- Nameserver information
- Registration status information

### External Threat Intelligence
Optional integration with:
- URLhaus
- VirusTotal

External intelligence lookups are disabled by default and can be enabled for an investigation.

### Explainable Risk Assessment
PhishLens X combines investigation evidence into a heuristic risk score.

The current scoring model considers:
- Insecure HTTP
- Suspicious URL keywords
- IP-based URLs
- `@` symbol usage
- Unicode homograph indicators
- Potential brand impersonation
- External threat intelligence matches
- Redirect behaviour
- Domain registration age

Risk scores are capped at 100.

| Score | Severity |
|---|---|
| 0–19 | Informational |
| 20–39 | Low |
| 40–59 | Medium |
| 60–79 | High |
| 80–100 | Critical |

**Important:** The score is a heuristic assessment based on configured indicators. It is not a statistical probability of maliciousness and does not guarantee that a URL is safe or malicious.

## Technology Stack

### Frontend
- React 19
- TypeScript
- Vite
- Tailwind CSS 4
- Lucide React
- jsPDF

### Backend
- Python
- FastAPI
- Pydantic
- Uvicorn

### Analysis Libraries
- dnspython
- tldextract
- RapidFuzz
- idna
- confusable-homoglyphs
- Requests
- urllib3

## Architecture

```text
                  USER
                   |
                   v
          React Investigation UI
                   |
                   | HTTP POST /analyze
                   v
             FastAPI Backend
                   |
                   v
          Investigation Engine
                   |
       +-----------+-----------+
       |           |           |
       v           v           v
   URL Analysis  Unicode    Brand Detection
       |         Analysis        |
       +-----------+-------------+
                   |
                   v
           Redirect Analysis
                   |
                   v
        DNS / IP / ASN Analysis
                   |
                   v
        Domain Registration
                   |
                   v
       External Threat Intelligence
          (Optional Lookups)
                   |
                   v
             Risk Engine
                   |
                   v
        Findings and Recommendations
                   |
                   v
          Investigation Report
                   |
                   v
          React Dashboard
```

## Project Structure

```text
PhishLens-X/
|
|-- backend/
|   |-- analyzers/
|   |   |-- brand_analyzer.py
|   |   |-- redirect_analyzer.py
|   |   |-- unicode_analyzer.py
|   |   |-- url_analyzer.py
|   |
|   |-- detection/
|   |   |-- investigation_engine.py
|   |   |-- risk_engine.py
|   |
|   |-- intelligence/
|       |-- asn_analyzer.py
|       |-- dns_analyzer.py
|       |-- ip_analyzer.py
|       |-- threat_intel.py
|       |-- tls_analyzer.py
|       |-- virustotal_analyzer.py
|       |-- whois_analyzer.py
|
|-- frontend/
|   |-- src/
|   |   |-- components/
|   |   |-- services/
|   |   |-- utils/
|
|-- tests/
|-- images/
|-- reports/
|-- requirements.txt
```

## Installation and Setup

### Prerequisites

- Python 3.10 or later
- Node.js and npm
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/adhwaith-7/PhishLens-X.git
cd PhishLens-X
```

### 2. Set Up the Backend

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

Start the backend:

```powershell
python -m uvicorn backend.main:app --reload
```

Backend address:

```text
http://127.0.0.1:8000
```

Interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

### 3. Set Up the Frontend

Open another terminal:

```powershell
cd frontend
npm install
npm run dev
```

Frontend address:

```text
http://localhost:5173
```

## API Reference

### Health Check

**GET /**

Returns the backend project status and version.

### URL Investigation

**POST /analyze**

Example request:

```json
{
  "url": "https://example.com",
  "include_external_intel": false
}
```

Set `include_external_intel` to `true` to request optional external threat intelligence lookups.

The investigation response can include:
- URL analysis
- Redirect analysis
- Unicode analysis
- Brand impersonation findings
- DNS analysis
- IP and ASN information
- Domain registration information
- External intelligence results
- Risk assessment
- Analysis coverage
- Key findings
- Recommendations

## Running Tests

The repository includes backend tests.

Install pytest if it is not already installed:

```powershell
pip install pytest
```

Run:

```powershell
python -m pytest
```

### Frontend Build

```powershell
cd frontend
npm run build
```

### Frontend Lint

```powershell
npm run lint
```

## Security Considerations

PhishLens X is an investigation and analysis tool. It should not be treated as a standalone security decision system.

- Risk scores are heuristic assessments, not proof of malicious activity.
- External threat intelligence depends on third-party service availability and response quality.
- External intelligence lookups are optional.
- API credentials should be stored in environment variables, never committed to source control.
- The current frontend API configuration uses a local development backend address.
- The backend CORS configuration currently permits the local Vite development origins.

Before public deployment, review URL fetching, redirect handling, DNS resolution, SSRF protections, request timeouts, rate limiting, API configuration and production CORS settings.

## Current Development Status

PhishLens X is an actively developed project.

The current version includes a functional investigation interface, backend analysis pipeline, heuristic risk assessment, investigation history and report export functionality.

Production deployment and comprehensive security hardening remain separate tasks.

## Future Improvements

- Configurable frontend and backend deployment environments
- Authentication and role-based access control
- Investigation persistence using a database
- Improved detection coverage and validation
- Background analysis for longer investigations
- Automated CI testing
- Additional threat intelligence integrations
- Comprehensive backend security testing

## Author

**Adhwaith Prakash**

GitHub: https://github.com/adhwaith-7

Repository: https://github.com/adhwaith-7/PhishLens-X
