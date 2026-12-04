"""
Rule-based Threat Detection Engine for Log Analysis.
Parses Nginx/Apache Combined Access Logs and flags security events
mapped to MITRE ATT&CK techniques.
"""

import re
import urllib.parse
from datetime import datetime

# Regex pattern for Nginx/Apache Combined Log Format
# Format: 127.0.0.1 - - [27/Jun/2026:19:04:03 +0530] "GET /path HTTP/1.1" 200 2326 "referer" "user-agent"
LOG_PATTERN = re.compile(
    r'^(\S+) \S+ \S+ \[(.*?)\] "(\S+) (.*?) \S+" (\d+) (\S+)'
)

def parse_log_line(line: str) -> dict | None:
    """Parse a single combined log line into a structured dict."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        # Robust fallback: extract key fields with targeted regex patterns
        # instead of brittle whitespace splitting that shifts on variable-length fields.
        ip_m  = re.search(r'^(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)', line)
        # Match a quoted HTTP request string: "METHOD /path HTTP/x.x"
        req_m = re.search(r'"([A-Z]{3,8})\s+(\S+)\s+HTTP/[\d.]+?"', line)
        # Match a 3-digit HTTP status code following the quoted request
        st_m  = re.search(r'HTTP/[\d.]+?"\s+(\d{3})', line)

        if ip_m:
            return {
                "source_ip": ip_m.group(1),
                "timestamp":  datetime.utcnow().isoformat() + "Z",
                "method":  req_m.group(1) if req_m else "UNKNOWN",
                "path":    req_m.group(2) if req_m else "/",
                "status":  int(st_m.group(1)) if st_m else 200,
                "bytes":   0,
                "raw":     line,
            }
        return None
    
    ip, timestamp_str, method, path, status, bytes_sent = match.groups()
    
    # Try parsing timestamp to ISO 8601
    try:
        # Format: 27/Jun/2026:19:04:03 +0530
        # Strip timezone offset for simplicity
        time_part = timestamp_str.split()[0]
        dt = datetime.strptime(time_part, "%d/%b/%Y:%H:%M:%S")
        timestamp = dt.isoformat() + "Z"
    except Exception:
        timestamp = datetime.utcnow().isoformat() + "Z"

    return {
        "source_ip": ip,
        "timestamp": timestamp,
        "method": method,
        "path": path,
        "status": int(status),
        "bytes": int(bytes_sent) if bytes_sent.isdigit() else 0,
        "raw": line
    }


def analyze_log_data(logs: str, db_path: str = None, user_id: int = None) -> list[dict]:
    """
    Parse multiple lines of log data and analyze them for threat alerts.
    Returns a list of structured alerts ready to be saved in the database.
    """
    alerts = []
    lines = [line.strip() for line in logs.split("\n") if line.strip()]
    
    # Load custom rules from database if possible
    custom_rules = []
    if db_path and user_id:
        try:
            from .storage import get_soc_rules
            custom_rules = [r for r in get_soc_rules(db_path, user_id) if r.get("enabled")]
        except Exception as err:
            # Avoid logging too heavily, just fallback
            pass

    # Track states for session-level detections like brute-force or rapid scanning
    # key: source_ip
    auth_failed_attempts = {}
    fuzzing_attempts = {}

    parsed_entries = []
    for line in lines:
        parsed = parse_log_line(line)
        if parsed:
            parsed_entries.append(parsed)

    for entry in parsed_entries:
        raw_path = entry["path"]
        decoded_path = urllib.parse.unquote(raw_path).lower()
        ip = entry["source_ip"]
        status = entry["status"]
        method = entry["method"]

        detected_alert = None

        # Check custom rules first
        for rule in custom_rules:
            try:
                pat = re.compile(rule["pattern"], re.IGNORECASE)
                if pat.search(decoded_path) or pat.search(entry["raw"].lower()):
                    detected_alert = {
                        "source_ip": ip,
                        "created_at": entry["timestamp"],
                        "attack_type": rule["attack_type"],
                        "severity": rule["severity"],
                        "mitre_tactic": rule["mitre_tactic"],
                        "mitre_technique": rule["mitre_technique"],
                        "log_message": entry["raw"]
                    }
                    break
            except Exception:
                pass

        if detected_alert:
            alerts.append(detected_alert)
            continue


        # 1. SQL Injection Detection (SQLi)
        # Search for SQL keywords, tautologies, or comments in query parameters
        sqli_patterns = [
            r"union\s+select",
            r"select\s+.*?\s+from",
            r"insert\s+into",
            r"delete\s+from",
            r"'\s*or\s*'\d+'\s*=\s*'\d+",
            r"'\s*or\s*\d+\s*=\s*\d+",
            r"information_schema",
            r"syscol",
            r"benchmark\s*\(",
            r"pg_sleep\s*\(",
            r"waitfor\s+delay"
        ]
        if any(re.search(pat, decoded_path) for pat in sqli_patterns):
            detected_alert = {
                "source_ip": ip,
                "created_at": entry["timestamp"],
                "attack_type": "SQL Injection Attempt",
                "severity": "high",
                "mitre_tactic": "Initial Access",
                "mitre_technique": "T1190 - Exploit Public-Facing Application",
                "log_message": entry["raw"]
            }

        # 2. Cross-Site Scripting (XSS)
        # Search for script tags, event handlers, or alert calls in query params
        elif any(pat in decoded_path for pat in ["<script", "javascript:", "onerror", "onload", "alert(", "document.cookie", "src="]) and ("<" in decoded_path or "%3c" in decoded_path):
            detected_alert = {
                "source_ip": ip,
                "created_at": entry["timestamp"],
                "attack_type": "Cross-Site Scripting (XSS)",
                "severity": "medium",
                "mitre_tactic": "Initial Access",
                "mitre_technique": "T1190 - Exploit Public-Facing Application",
                "log_message": entry["raw"]
            }

        # 3. Path Traversal
        # Look for parent directory references or sensitive files
        elif any(pat in decoded_path for pat in ["../", "..\\", "%2e%2e%2f", "%2e%2e%5c", "/etc/passwd", "/etc/shadow", "win.ini", "boot.ini"]):
            detected_alert = {
                "source_ip": ip,
                "created_at": entry["timestamp"],
                "attack_type": "Path Traversal Attempt",
                "severity": "high",
                "mitre_tactic": "Initial Access",
                "mitre_technique": "T1190 - Exploit Public-Facing Application",
                "log_message": entry["raw"]
            }

        # 4. Authentication Brute Force
        # Look for multiple failed login requests (POST requests returning 401 or 302 that don't redirect to dashboard)
        elif ("/login" in decoded_path or "/auth/login" in decoded_path) and method == "POST":
            # For this engine, we will assume status codes of 401, 403 or redirecting back to login (or 200 on login if page is re-rendered with error) represent failed attempts.
            # In a simplified log parser, if the status is 401 (Unauthorized) or 403, or it receives a 200 OK (which Flask often returns when validation fails and signup/login page is re-rendered)
            if status in (401, 403, 200):
                auth_failed_attempts[ip] = auth_failed_attempts.get(ip, 0) + 1
                if auth_failed_attempts[ip] >= 3:
                    detected_alert = {
                        "source_ip": ip,
                        "created_at": entry["timestamp"],
                        "attack_type": "Credential Stuffing / Brute Force",
                        "severity": "high",
                        "mitre_tactic": "Credential Access",
                        "mitre_technique": "T1110 - Brute Force",
                        "log_message": entry["raw"]
                    }

        # 5. Scanner & Directory Fuzzing
        # Looking for sensitive patterns: .env, .git, config.php, backup.sql, phpinfo.php
        elif any(pat in decoded_path for pat in [".git", ".env", ".aws", "wp-admin", "wp-login.php", "phpinfo.php", "phpmyadmin", "config.json", "backup", "dump.sql"]):
            fuzzing_attempts[ip] = fuzzing_attempts.get(ip, 0) + 1
            severity = "medium" if fuzzing_attempts[ip] >= 3 else "low"
            detected_alert = {
                "source_ip": ip,
                "created_at": entry["timestamp"],
                "attack_type": "Active Reconnaissance / Directory Fuzzing",
                "severity": severity,
                "mitre_tactic": "Reconnaissance",
                "mitre_technique": "T1595 - Active Scanning",
                "log_message": entry["raw"]
            }

        # 6. General Rapid 404 Scanning
        elif status == 404:
            fuzzing_attempts[ip] = fuzzing_attempts.get(ip, 0) + 1
            if fuzzing_attempts[ip] >= 5:
                detected_alert = {
                    "source_ip": ip,
                    "created_at": entry["timestamp"],
                    "attack_type": "Suspicious Activity (Web Fuzzing)",
                    "severity": "medium",
                    "mitre_tactic": "Reconnaissance",
                    "mitre_technique": "T1595 - Active Scanning",
                    "log_message": entry["raw"]
                }

        if detected_alert:
            alerts.append(detected_alert)

    # De-duplicate alerts from the same IP/Attack type that occur in the same batch
    # keeping the latest one but updating description if necessary.
    unique_alerts = []
    seen = set()
    for a in reversed(alerts):
        key = (a["source_ip"], a["attack_type"])
        if key not in seen:
            unique_alerts.append(a)
            seen.add(key)
            
    return list(reversed(unique_alerts))


def generate_mock_logs() -> str:
    """Generate a string containing realistic web logs showcasing several attacks."""
    now = datetime.now()
    # Format Nginx date format: [27/Jun/2026:19:04:03 +0530]
    fmt = now.strftime("%d/%b/%Y:%H:%M:%S") + " +0530"

    logs = [
        # Normal Traffic
        f'192.168.1.10 - - [{fmt}] "GET /static/css/app.css HTTP/1.1" 200 4521 "http://localhost/" "Mozilla/5.0"',
        f'192.168.1.10 - - [{fmt}] "GET /dashboard HTTP/1.1" 200 12041 "http://localhost/" "Mozilla/5.0"',
        
        # SQL Injection scanning (Critical/High)
        f'185.220.101.4 - - [{fmt}] "GET /api/history?limit=10%20UNION%20SELECT%20null,username,password%20FROM%20users HTTP/1.1" 500 245 "-" "sqlmap/1.8.2"',
        f'185.220.101.4 - - [{fmt}] "GET /api/history?limit=5%20AND%201=1 HTTP/1.1" 200 512 "-" "sqlmap/1.8.2"',
        
        # Directory brute forcing (Medium/Low)
        f'89.248.165.2 - - [{fmt}] "GET /.git/config HTTP/1.1" 404 153 "-" "Mozilla/5.0"',
        f'89.248.165.2 - - [{fmt}] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0"',
        f'89.248.165.2 - - [{fmt}] "GET /wp-login.php HTTP/1.1" 404 153 "-" "Mozilla/5.0"',
        f'89.248.165.2 - - [{fmt}] "GET /phpinfo.php HTTP/1.1" 404 153 "-" "Mozilla/5.0"',
        
        # Normal Traffic
        f'66.249.66.1 - - [{fmt}] "GET / HTTP/1.1" 200 8023 "-" "Googlebot/2.1"',
        
        # Cross Site Scripting (XSS) (Medium)
        f'45.83.67.11 - - [{fmt}] "GET /dashboard?search=%3Cscript%3Ealert(document.cookie)%3C/script%3E HTTP/1.1" 200 8023 "http://localhost/" "Mozilla/5.0"',
        
        # Path Traversal (High)
        f'109.23.4.92 - - [{fmt}] "GET /api/export/../../../../etc/passwd/json HTTP/1.1" 400 95 "-" "Mozilla/5.0"',
        
        # Authentication Brute force (High)
        f'182.16.2.3 - - [{fmt}] "POST /auth/login HTTP/1.1" 401 532 "http://localhost/auth/login" "Mozilla/5.0"',
        f'182.16.2.3 - - [{fmt}] "POST /auth/login HTTP/1.1" 401 532 "http://localhost/auth/login" "Mozilla/5.0"',
        f'182.16.2.3 - - [{fmt}] "POST /auth/login HTTP/1.1" 401 532 "http://localhost/auth/login" "Mozilla/5.0"',
        f'182.16.2.3 - - [{fmt}] "POST /auth/login HTTP/1.1" 401 532 "http://localhost/auth/login" "Mozilla/5.0"'
    ]
    return "\n".join(logs)
