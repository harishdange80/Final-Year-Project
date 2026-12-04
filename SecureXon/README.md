# ⚡ SecureXon (v2) — Cyberpunk Web Security Toolkit

> [!WARNING]
> **Authorized Use Only:** SecureXon is designed for educational purposes, security research, and authorized penetration testing. Do not run scans against targets without prior written consent.

SecureXon is a production-ready, security reconnaissance and vulnerability scanning suite built using Flask. It features a fully-realized neon-cyberpunk terminal interface, secure multi-user authentication, concurrent background scan queues, detailed PDF/JSON reporting, and an **AI-powered SOC (Security Operations Center) Analyst** powered by Google Gemini to analyze scan reports and guide remediation.

---

## 🚀 Key Features

- **🌐 Advanced Reconnaissance Modules:**
  - **DNS Lookup:** Resolves hostnames to IP addresses.
  - **Port Scanner:** Fast, threaded TCP scanner with common and extended port profiles.
  - **Security Headers Checker:** Inspects HTTP responses for crucial security headers (`X-Frame-Options`, `Content-Security-Policy`, etc.).
  - **Technology Fingerprinting:** Safe 40 KB sampling of HTML structures to identify frameworks, libraries, and web server software.
  - **Subdomain Brute-forcing:** High-performance DNS subdomain dictionary attack.
  - **Directory Discovery:** Web path finder using targeted HTTP dictionary enumeration.

- **🤖 AI SOC Analyst (Gemini-Powered):**
  - Instant briefing generation summarizing the target's risk profile and security posture.
  - Interactive chat interface allowing developers to ask remediation questions directly based on the scan results.
  - Safe, rule-based fallback if no API key is configured.

- **🔒 Production-Grade Security & Controls:**
  - **SSRF Guard:** Bulletproof protection blocking private, loopback, and local IP ranges (`127.0.0.1`, `10.0.0.0/8`, etc.).
  - **Authentication Layer:** Secure login, signup, and session persistence using Flask-Login and PBKDF2-SHA256 password hashing.
  - **Rate Limiting:** Fine-grained API limits per IP using Flask-Limiter.
  - **CSRF Protection:** Secure forms and authenticated AJAX endpoints.
  - **Security Headers:** Enforces strict headers on all responses.

---

## 🛠️ Tech Stack & Architecture

- **Backend:** Flask (Python 3)
- **Database:** SQLite3 (custom lightweight storage wrapper)
- **Task Queue:** Threaded background worker pool for non-blocking asynchronous scans
- **AI Integration:** Google Gemini API (`gemini-2.0-flash`)
- **Reporting:** ReportLab PDF generator
- **Frontend:** Neon cyberpunk theme with CSS custom properties, canvas-based retro grid, and real-time JavaScript scanner engine

---

## ⚡ Quick Start

### 1. Clone & Navigate
```bash
cd "d:\Gemini Project\Final Year Project\SecureXon"
```

### 2. Set Up Virtual Environment & Dependencies
Create and activate the virtual environment to keep your packages isolated.

**On Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**On Windows (CMD):**
```cmd
python -m venv venv
venv\Scripts\activate.bat
```

**On Linux/macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
```

Install packages:
```bash
pip install -r requirements.txt
```

> [!IMPORTANT]
> **Troubleshooting `Cannot find module urllib3.util.retry` / Missing Dependencies:**
>
> If you experience dependency issues (e.g., Python cannot find `urllib3` or `requests`):
> 1. Make sure your virtual environment is **active** (look for `(venv)` in your terminal prompt).
> 2. If using an IDE (like VS Code or Cursor), open the Command Palette (`Ctrl + Shift + P`), select **Python: Select Interpreter**, and point it to the local virtual environment interpreter: `d:\Gemini Project\Final Year Project\SecureXon\venv\Scripts\python.exe`.

### 3. Environment Configuration
Create a `.env` file from the provided template:
```bash
copy .env.example .env
```
Open `.env` and set your secrets:
- `SECRET_KEY`: A strong, random key to secure user sessions and CSRF tokens.
- `GEMINI_API_KEY`: *(Optional)* Your Google AI Gemini key to activate the SOC Analyst chat feature.
- `SHODAN_API_KEY`: *(Optional)* For integration with Shodan intelligence.

### 4. Run the Toolkit
Start the Flask development server:
```bash
python run.py
```
Open **`http://127.0.0.1:5000`** in your browser.

---

## 📂 Project Structure

```
SecureXon/
├── .env.example            ← Env configuration template
├── .env                    ← Active secrets (do not commit!)
├── .gitignore              ← Excludes venv, sqlite, and log folders
├── Dockerfile              ← Container setup
├── docker-compose.yml      ← Multi-container stack (if applicable)
├── requirements.txt        ← Project requirements
├── run.py                  ← Toolkit entry point
├── pytest.ini              ← Testing config
│
├── wordlists/
│   ├── subdomains.txt      ← Dictionary for subdomain discovery
│   └── directories.txt     ← Dictionary for path discovery
│
├── logs/                   ← Rotating file logs (securitry.log)
├── instance/               ← SQLite database storage (securitry.sqlite3)
│
└── app/
    ├── __init__.py         ← Flask app factory
    ├── config.py           ← Config parsing (Dev/Prod/Testing profiles)
    ├── extensions.py       ← Flask-Login, Limiter, and CSRF setup
    ├── models.py           ← Flask-Login compatible User model
    │
    ├── blueprints/
    │   ├── auth.py         ← Login, register, session endpoints
    │   ├── main.py         ← Main dashboard and public UI
    │   └── api.py          ← Core scan actions, history, exports, & SOC analyst
    │
    ├── scanners/
    │   ├── ip_lookup.py    ← DNS resolution engine
    │   ├── ports.py        ← Threaded port scanner
    │   ├── headers.py      ← HTTP security headers checker
    │   ├── tech.py         ← HTML scraper and tech fingerprinting
    │   ├── subdomains.py   ← Subdomain brute-forcer
    │   └── directories.py  ← Directory brute-forcer
    │
    ├── utils/
    │   ├── validators.py   ← Domain validation, email, password strength, SSRF protection
    │   ├── http_client.py  ← Custom HTTP Session with Retry adapters
    │   ├── storage.py      ← SQL database schema and queries
    │   └── logger.py       ← Console & rotating file logger setup
    │
    ├── static/
    │   ├── css/app.css     ← Vanilla neon-cyberpunk UI stylesheets
    │   └── js/
    │       ├── bg.js       ← Canvas-based cyberpunk digital grid animation
    │       ├── app.js      ← Global core UI helpers
    │       └── scanner.js  ← Ajax scanning, result rendering, and exports
    │
    └── templates/
        ├── base.html       ← Nav, base layout, and scanline shaders
        ├── index.html      ← Terminal welcome landing page
        ├── dashboard.html  ← Scanning console & SOC chatbot
        └── auth/
            ├── login.html  ← Login credentials panel
            └── signup.html ← User registration panel
```

---

## 📡 API Reference

### User Authentication

#### `POST /auth/api/signup`
Creates a new user profile.
- **Request Body:**
  ```json
  {
    "username": "hacker_one",
    "email": "hacker@example.com",
    "password": "StrongPassword123!",
    "confirm_password": "StrongPassword123!"
  }
  ```

#### `POST /auth/api/login`
Initializes a user session.
- **Request Body:**
  ```json
  {
    "email": "hacker@example.com",
    "password": "StrongPassword123!",
    "remember": true
  }
  ```

---

### Scanning & Exports

#### `POST /api/scan` *(Requires Authentication)*
Queue a security scan for a target.
- **Request Body:**
  ```json
  {
    "url": "https://example.com",
    "options": {
      "ports": true,
      "headers": true,
      "tech": true,
      "subdomains": false,
      "directories": false
    }
  }
  ```

#### `GET /api/history` *(Requires Authentication)*
Retrieves all completed and pending scans initiated by the authenticated user.

#### `GET /api/export/<scan_id>/json` *(Requires Authentication)*
Downloads raw scan results in JSON format.

#### `GET /api/export/<scan_id>/pdf` *(Requires Authentication)*
Generates and downloads a polished PDF report outlining vulnerability flags, service mappings, and score.

---

### AI SOC Analyst Chat

#### `GET /api/analyst/assets` *(Requires Authentication)*
Retrieves the list of unique domains scanned by the user along with their respective risk details.

#### `POST /api/analyst/chat` *(Requires Authentication)*
Queries the AI security assistant regarding a scan result.
- **Request Body:**
  ```json
  {
    "scan_id": 42,
    "message": "Explain how I can fix the missing Content-Security-Policy header."
  }
  ```
  *Note:* Leaving `"message"` empty or set to `"briefing"` returns a complete structured analysis briefing.

---

## 🔒 Security Configuration Details

1. **PBKDF2-SHA256 Hashing:** All password secrets are stored as secure hashes, generated dynamically using standard Werkzeug security utilities.
2. **SSRF Guard:** All target hostnames resolve to an IP address, which is validated against local/private network ranges before the request is dispatched.
3. **Session Cookies:** Enforces strict parameters (`HttpOnly`, `SameSite=Lax`, and `Secure` in production) to prevent session hijacking.
4. **Limiter Details:**
   - Scanner endpoint: `12 requests per minute`
   - Authentication actions: `10 logins per minute`, `5 signups per minute`
