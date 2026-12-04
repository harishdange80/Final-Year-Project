# SecureXon (v2) — Cyberpunk Security Recon & SOC Analyst Codebase Guide

This document provides a comprehensive overview of the **SecureXon** codebase, including its architecture, database design, backend scanners, SOC rules engine, frontend styling, and AI integration. It is designed to help Google Gemini (or any other LLM) fully understand the project structure, design patterns, and logic flow for development, debugging, and extension.

---

## 📂 Project Directory Structure

```
SecureXon/
├── .env                    ← Active configuration and API credentials (not committed)
├── .env.example            ← Configuration template
├── requirements.txt        ← Python dependencies
├── run.py                  ← Application entry point (runs the Flask app)
├── pytest.ini              ← Testing configuration
├── Dockerfile              ← Containerization definition
├── docker-compose.yml      ← Container orchestration setup
├── wordlists/
│   ├── subdomains.txt      ← Dictionary file for subdomain enumeration
│   └── directories.txt     ← Dictionary file for directory brute-forcing
├── instance/
│   └── securitry.sqlite3   ← SQLite3 database (holds users, scans, rules, and alerts)
├── logs/
│   └── security.log        ← Rotating file logs for application activities
└── app/
    ├── __init__.py         ← Flask Application Factory setup
    ├── config.py           ← Environment config parsing (Dev, Production, Testing)
    ├── extensions.py       ← Setup for Flask-Login, Limiter, CSRF, and Mail
    ├── models.py           ← User model wrapper for Flask-Login sessions
    │
    ├── blueprints/
    │   ├── __init__.py
    │   ├── auth.py         ← Authentication endpoints (login, signup, session control)
    │   ├── main.py         ← Main dashboard rendering routing
    │   ├── api.py          ← Recon scanning queue, JSON/PDF reports, and SOC briefing/chat APIs
    │   ├── soc.py          ← Tier 1 (L1) SOC console alert management, log upload, and ATT&CK mapping
    │   └── settings.py     ← Settings panel (SMTP configs, API Keys, custom alerts, profiles)
    │
    ├── scanners/
    │   ├── ip_lookup.py    ← DNS hostname resolution & local SSRF verification
    │   ├── ports.py        ← Threaded port scanner with Banner Grabbing (SSH, FTP, MySQL, etc.)
    │   ├── headers.py      ← HTTP response security headers auditor
    │   ├── tech.py         ← HTML sampling and technology fingerprint scanner
    │   ├── subdomains.py   ← Multithreaded DNS subdomain brute-forcer
    │   ├── directories.py  ← HTTP web path path brute-forcer
    │   ├── ssl_check.py    ← SSL certificate verification (expiry, validity, issuer)
    │   ├── dns_check.py    ← DNS records lookup (A, AAAA, MX, TXT, CNAME)
    │   ├── robots.py       ← robots.txt parser (extracting disallowed directory paths)
    │   ├── whois_check.py  ← Whois domain registry details lookup
    │   ├── cookie_check.py ← Cookie flags auditor (Secure, HttpOnly, SameSite)
    │   ├── cors_check.py   ← Cross-Origin Resource Sharing (CORS) security policy auditor
    │   └── cve_lookup.py   ← CPE-based NVD lookup with OpenRouter AI False-Positive filtering
    │
    ├── utils/
    │   ├── storage.py      ← Custom database schema wrappers & SQLite queries
    │   ├── validator.py    ← Domain validation, email, password strength, and SSRF Guard
    │   ├── http_client.py  ← Custom HTTP Session with standard headers & Retry adapter
    │   ├── logger.py       ← Console & rotating file logging configuration
    │   ├── scheduler.py    ← APScheduler config for automatic, recurring security scans
    │   ├── soc_engine.py   ← Syslog parsing, regex matching, and MITRE ATT&CK mapper
    │   └── analyst_engine.py ← Primary AI briefing & chat engine (Google Gemini API wrapper)
    │
    ├── static/
    │   ├── css/
    │   │   └── app.css     ← Core cyberpunk neon stylesheets & responsive layout
    │   └── js/
    │       ├── bg.js       ← Canvas-based cyberpunk digital grid matrix animations
    │       ├── app.js      ← Global UI helpers, tab navigators, and theme switchers
    │       └── scanner.js  ← Scan submission, AJAX real-time results updater, and exports
    │
    └── templates/
        ├── base.html       ← Standard cyberpunk layout with scanline shader effects
        ├── index.html      ← Terminal-styled welcome landing page
        ├── dashboard.html  ← Target scanner console panel & SOC chat window
        ├── soc.html        ← Tier 1 SOC alert review dashboard & MITRE mapping matrix
        ├── settings.html   ← API keys, credentials, custom rules, & profile configuration panels
        └── auth/
            ├── login.html  ← Cyberpunk login panel
            └── signup.html ← Cyberpunk registration panel
```

---

## 🗄️ Database Schema & SQLite Storage Layer

Located at [storage.py](file:///d:/Gemini Project/Final Year Project/SecureXon/app/utils/storage.py). The system initializes four main SQLite tables:

### 1. `users` Table
Stores registered accounts and their customized settings or API keys:
*   `id`: Primary key (Autoincrement)
*   `username` / `email`: Unique strings for credentials
*   `password`: Hash (PBKDF2-SHA256 hashed using Werkzeug)
*   `created_at`: Datetime string
*   `gemini_key` / `openai_key` / `openrouter_key`: Optional user-specified AI API keys
*   `telegram_bot_token` / `telegram_chat_id`: Optional keys for real-time notification alerts

### 2. `scans` Table
Stores history of all targets scanned:
*   `id`: Primary key
*   `user_id`: Foreign key reference to `users(id)`
*   `created_at`: Datetime string
*   `target_url` / `hostname`: URL and resolved host address
*   `risk_score`: Total severity rating (0 - 100)
*   `risk_level`: LOW, MEDIUM, or HIGH risk evaluation
*   `result_json`: Large JSON containing the serialized scanner results
*   `status`: Scan execution state (`pending`, `running`, `completed`, `failed`)
*   `tags`: User tags for categorizing scans

### 3. `soc_alerts` Table
Holds alerts parsed from uploaded system or server log files:
*   `id`: Primary key
*   `user_id`: Foreign key reference to `users(id)`
*   `created_at`: Log insertion timestamp
*   `source_ip`: IP of the attacker / requester
*   `attack_type`: Category (e.g., SQL Injection, XSS, Path Traversal, Brute Force)
*   `severity`: LOW, MEDIUM, HIGH, or CRITICAL
*   `mitre_tactic` / `mitre_technique`: ATT&CK mapping tags (e.g. *Initial Access*, *T1190*)
*   `log_message`: Raw content of the log line
*   `status`: Alert audit state (`new`, `acknowledged`, `resolved`, `false_positive`)
*   `notes`: Incident investigator comments

### 4. `soc_rules` Table
Custom regular expression patterns for parsing threat logs:
*   `id`: Primary key
*   `user_id`: Reference to the creator
*   `name` / `pattern`: Threat signature name and regular expression
*   `attack_type` / `severity` / `mitre_tactic` / `mitre_technique`: Default indicators applied to matching log lines

---

## 📡 Backend Scanners (Recon & Audit Modules)

The core scanner uses a threaded, non-blocking **Background Worker Pool** (in [scanner_queue.py](file:///d:/Gemini Project/Final Year Project/SecureXon/app/utils/scanner_queue.py)) to process modules asynchronously.

### 🛡️ SSRF Protection (SSRF Guard)
Prior to running any scan, `app/utils/validators.py` resolves the domain name and checks it against private, loopback, and local network ranges (e.g., `127.0.0.1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254`). If the resolved IP is private, the scan is aborted to prevent server-side request forgery attacks.

### 🔍 Scanner Modules Checklist:
1.  **IP Lookup (`ip_lookup.py`):** Resolves the target host to an IPv4/IPv6 address.
2.  **Port Scanner (`ports.py`):** Uses `concurrent.futures.ThreadPoolExecutor` to probe TCP ports.
    *   **Banner Grabbing:** On successful connection (state is `"open"`), it queries ports 21, 22, 25, 110, 143, and 3306 for their service banners (e.g., `SSH-2.0-OpenSSH_8.2p1`).
3.  **Security Headers (`headers.py`):** Audits headers like CSP, X-Frame-Options, HSTS, and Referrer-Policy.
4.  **Tech Fingerprinting (`tech.py`):** Extracts server types (`Server`, `X-Powered-By`) and matches HTML patterns to identify technologies (like `WordPress`, `jQuery`, `Bootstrap`, `React`).
5.  **Subdomain Brute-Forcing (`subdomains.py`):** Performs multithreaded dictionary enumeration using `wordlists/subdomains.txt`.
6.  **Directory Discovery (`directories.py`):** Enumerates paths (e.g., `/admin`, `/wp-login.php`) via target HTTP dictionary probes.
7.  **SSL auditor (`ssl_check.py`):** Handshakes via SSL/TLS socket to check certificate issue/expiry dates.
8.  **DNS Auditor (`dns_check.py`):** Queries DNS records (A, AAAA, MX, TXT, CNAME).
9.  **robots.txt Parser (`robots.py`):** Fetches and reads `robots.txt` paths to check for exposed directories.
10. **Cookie Auditor (`cookie_check.py`):** Analyzes flags on session cookies (Secure, HttpOnly, SameSite).
11. **CORS Auditor (`cors_check.py`):** Verifies access controls to prevent credentials leak.
12. **CVE Lookup Engine (`cve_lookup.py`):** Combines detected technologies and open port banners.
    *   **CPE Mapping:** Maps keywords to CPE 2.3 format (e.g. `Apache 2.4.49` $\rightarrow$ `cpe:2.3:a:apache:http_server:2.4.49`).
    *   **NVD Querying:** Searches NVD API v2 with the constructed CPE first (`cpeName`), falling back to string search (`keywordSearch`) if unsuccessful.
    *   **Throttling Handler:** Inspects response codes; retries `403` / `503` rate limits with exponential backoff.
    *   **AI False-Positive Filter:** Passes all raw CVE findings to OpenRouter's `google/gemini-2.0-flash` to remove out-of-context vulnerabilities (e.g. Windows-only CVEs showing on Linux targets).

---

## 🤖 AI Integration (Analyst Engine)

AI functionality is split into two systems depending on the feature requirement:

### 1. The SOC Chatbot & Briefings (Gemini API)
Located at [analyst_engine.py](file:///d:/Gemini Project/Final Year Project/SecureXon/app/utils/analyst_engine.py). It uses the direct Google Gemini Developer API (`gemini-2.0-flash` model):
*   **Executive Briefings:** Renders detailed summaries of risk reports, categorizing port, security header, and SSL exposures.
*   **SOC Interactive Chat:** An endpoint `/api/analyst/chat` where users can ask questions about specific scan results. It prompts Gemini with the entire scan context so the AI can provide tailored remediation advice.

### 2. CVE False-Positive Filtering (OpenRouter API)
Integrated inside [cve_lookup.py](file:///d:/Gemini Project/Final Year Project/SecureXon/app/scanners/cve_lookup.py). It calls the OpenRouter chat completion API with the model `google/gemini-2.0-flash`:
*   Reads the `OPENROUTER_API_KEY` from the env settings.
*   Sends the target environment profile (web technologies, open ports, and banners) and the raw list of vulnerabilities.
*   Instructs the model to return a cleaned, JSON-formatted list of findings with irrelevant CVE entries filtered out.

---

## 🛡️ Security Measures & Production Controls

1.  **Rate Limiting (Flask-Limiter):** Applies limits using an in-memory storage fallback. Scan triggers are capped at `12 requests per minute` per IP address. Logins are capped at 10/min, and Signups at 5/min.
2.  **CSRF Protection (Flask-WTF):** Enforces CSRF tokens on forms and AJAX POST actions (configured in `static/js/app.js` to automatically attach header `X-CSRFToken` to jQuery/Fetch requests).
3.  **Werkzeug Hashing:** Passwords are never stored in plain text. PBKDF2-SHA256 hashing is enforced.
4.  **Strict Security Response Headers:** Every HTTP response generated by Flask carries `X-Frame-Options: SAMEORIGIN` and `X-Content-Type-Options: nosniff` protection headers.

---

## 💻 Frontend & Retro Cyberpunk Styling

SecureXon v2 implements a responsive neon-cyberpunk terminal design.
*   **UI Foundation ([app.css](file:///d:/Gemini Project/Final Year Project/SecureXon/app/static/css/app.css)):** Built using CSS variable tokens defining the theme:
    *   `--bg-dark`: `#03070a` (Rich deep space)
    *   `--primary`: `#00d4ff` (Neon Cyan)
    *   `--accent`: `#ff007f` (Neon Magenta)
    *   `--success`: `#00ff88` (Neon Green)
    *   `--warn`: `#ffb800` (Cyber Orange)
    *   `--danger`: `#ff3860` (Cyber Red)
*   **Grid Grid Animation ([bg.js](file:///d:/Gemini Project/Final Year Project/SecureXon/app/static/js/bg.js)):** Uses a Canvas-based digital background matrix animation that responds to interactions.
*   **Dynamic Scanning engine ([scanner.js](file:///d:/Gemini Project/Final Year Project/SecureXon/app/static/js/scanner.js)):** Submits scan settings via AJAX, polls the task status at `/api/scan/<id>`, and updates progress bars, charts, and table cards dynamically in real-time.

---

## ⚙️ Environment Variables (`.env`)

To run the project, a `.env` file must be present in the root directory. Below are the key configuration options:

```bash
# Flask secret key (Use a secure string in production)
SECRET_KEY=your-random-secret-key

# Environment configuration: development | production
FLASK_ENV=development
FLASK_DEBUG=1

# Scan rate limiter configurations
SCAN_RATE_LIMIT=12

# Scan timeouts
PORT_SCAN_TIMEOUT=0.6
PORT_SCAN_WORKERS=100

# API Keys
GEMINI_API_KEY=AIzaSy...         # Used for the SOC Analyst Chat
OPENROUTER_API_KEY=sk-or-v1-...  # Used for CVE false-positive filtering
NVD_API_KEY=4d3895c5-...         # Used to increase NVD API rate limits
SHODAN_API_KEY=cIle...           # Used for Shodan IP threat intelligence

# Email notifications setup (SMTP server configurations)
MAIL_SERVER=smtp.gmail.com
MAIL_PORT=587
MAIL_USE_TLS=true
MAIL_USERNAME=your-email@gmail.com
MAIL_PASSWORD=your-app-password
MAIL_DEFAULT_SENDER=noreply@securexon.app
MAIL_NOTIFY_ON_HIGH_RISK=false
```

---

## 💡 Developer Guidelines for LLMs (How to extend this project)

When working on SecureXon:
1.  **Adding a Scanner:** Create the script in `app/scanners/`, write the function, and import/run it inside the worker thread loop in [scanner_queue.py](file:///d:/Gemini Project/Final Year Project/SecureXon/app/utils/scanner_queue.py). Update the database schema to capture the new keys if necessary.
2.  **Modifying APIs:** All scan execution endpoints, history fetches, and report exports reside in [api.py](file:///d:/Gemini Project/Final Year Project/SecureXon/app/blueprints/api.py).
3.  **SOC System Alterations:** Security log parsing logic resides in `app/utils/soc_engine.py`, while the frontend endpoints for rules, syslog feeds, and alert views are defined in [soc.py](file:///d:/Gemini Project/Final Year Project/SecureXon/app/blueprints/soc.py).
4.  **UI Updates:** Neon cyberpunk styles are strictly managed via HSL custom properties inside [app.css](file:///d:/Gemini Project/Final Year Project/SecureXon/app/static/css/app.css). Avoid ad-hoc inline styles. Use the canvas grid helpers in [bg.js](file:///d:/Gemini Project/Final Year Project/SecureXon/app/static/js/bg.js) for grid-aligned rendering.
