"""
analyst_engine.py — AI-Powered Security Analyst Engine.
Uses Google Gemini (gemini-2.0-flash) when GEMINI_API_KEY is set.
Falls back gracefully to the rules-based engine if the key is absent or API fails.
"""

import os
import logging
import requests

log = logging.getLogger(__name__)

# ── Gemini Config ─────────────────────────────────────────────────────────────
GEMINI_MODEL   = "gemini-2.0-flash"
GEMINI_TIMEOUT = 20


def _call_gemini(prompt: str, api_key: str | None = None) -> str | None:
    """
    Send a prompt to Google Gemini and return the text response.
    Returns None if the API key is missing or the call fails.
    """
    try:
        from flask import current_app
        if current_app:
            api_key = api_key or current_app.config.get("GEMINI_API_KEY")
    except Exception:
        pass
    api_key = api_key or os.environ.get("GEMINI_API_KEY") or ""
    if not api_key:
        return None

    # Use standard developer API endpoint compatible with standard API keys
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent?key={api_key}"

    headers = {
        "Content-Type": "application/json"
    }

    # Standard Gemini API payload format
    payload = {
        "contents": [
            {
                "parts": [
                    {"text": prompt}
                ]
            }
        ],
        "generationConfig": {
            "temperature": 0.4,
            "maxOutputTokens": 1024,
        }
    }
    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=GEMINI_TIMEOUT)
        if resp.status_code == 200:
            data = resp.json()
            # Try parsing standard generateContent response first
            try:
                text_val = data["candidates"][0]["content"]["parts"][0]["text"]
                if text_val:
                    return text_val
            except (KeyError, IndexError):
                pass

            # Fallback parsing in case of interactions-based structure
            steps = data.get("steps", [])
            if steps:
                for step in reversed(steps):
                    content_list = step.get("content", [])
                    for part in content_list:
                        if part.get("type") == "text" or "text" in part:
                            text_val = part.get("text")
                            if text_val:
                                return text_val

            log.warning("No text content found in Gemini response: %s", data)
            return None
        else:
            log.warning("Gemini API error %s: %s", resp.status_code, resp.text[:300])
            # If API key is explicitly invalid, return a readable message to prompt the user
            try:
                err_data = resp.json()
                err_status = err_data.get("error", {}).get("status", "")
                err_msg = err_data.get("error", {}).get("message", "")
                if err_status == "UNAUTHENTICATED" or "key not valid" in err_msg.lower() or "not authorized" in err_msg.lower():
                    return (
                        "### ❌ Authentication Failure\n"
                        "The configured Gemini API key is invalid or unauthorized.\n\n"
                        "**Fix:** Please verify the API key in your `.env` file or your profile settings. "
                        "A valid Gemini API key usually starts with `AIzaSy` or `AQ.`. "
                        "You can obtain a key from [Google AI Studio](https://aistudio.google.com/app/apikey)."
                    )
            except Exception:
                pass
            return None
    except Exception as exc:
        log.error("Gemini API exception: %s", exc)
        return None


# ── Executive Briefing ────────────────────────────────────────────────────────

def generate_briefing(scan) -> str:
    """Generate a highly detailed markdown executive briefing for a scan result."""
    res      = scan.get("result", {})
    target   = res.get("target", {})
    hostname = target.get("hostname", "unknown target")
    risk     = res.get("risk", {})
    score    = risk.get("score", 0)
    level    = risk.get("level", "LOW")

    # Analyze sections
    ports          = res.get("ports", [])
    open_ports     = [p for p in ports if p.get("state") == "open"]
    headers        = res.get("headers", {})
    missing_headers = headers.get("missing", [])
    ssl            = res.get("ssl", {})
    dns            = res.get("dns", {})
    robots         = res.get("robots", {})

    briefing = []
    briefing.append(f"### [EXECUTIVE BRIEFING] Asset: **{hostname}**")
    briefing.append(f"Security Posture Assessment: **{level} RISK** (Overall Score: **{score}/100**)\n")

    # Priority status
    if score >= 70:
        briefing.append("> ⚠️ **CRITICAL NOTIFICATION**: Multiple high-severity exposures detected. Immediate remediation is required to secure this asset against potential intrusion.")
    elif score >= 40:
        briefing.append("> ⚠ **WARNING**: Moderate vulnerability footprint identified. Corrective action should be scheduled to minimize exposure.")
    else:
        briefing.append("> ✓ **HEALTHY**: Standard baseline security parameters are met. Continue monitoring for configuration drift.")

    briefing.append("\n#### Key Findings Summary:")

    if open_ports:
        port_list = ", ".join([f"{p['port']}/{p['service']}" for p in open_ports])
        briefing.append(f"- **Exposed Services**: Detected {len(open_ports)} open port(s): `{port_list}`. Ensure unused services are firewalled.")
    else:
        briefing.append("- **Exposed Services**: No common TCP ports were found open. Good perimeter protection.")

    if missing_headers:
        briefing.append(f"- **Vulnerable Headers**: Missing {len(missing_headers)} critical HTTP security header(s). Specifically, lacks protection mechanisms for `{', '.join(missing_headers[:3])}`.")
    else:
        briefing.append("- **Vulnerable Headers**: All evaluated HTTP security headers are present. Excellent.")

    if ssl.get("enabled") is not False:
        if ssl.get("error"):
            briefing.append(f"- **SSL/TLS Certificate**: Security handshake failed: `{ssl.get('error')}`. HTTPS traffic is insecure.")
        elif ssl.get("expired"):
            briefing.append("- **SSL/TLS Certificate**: The HTTPS certificate is **EXPIRED**. Browsers will block connections.")
        else:
            briefing.append(f"- **SSL/TLS Certificate**: Valid SSL certificate active (Issuer: `{ssl.get('issuer_o', 'unknown')}`, Protocol: `{ssl.get('version', 'unknown')}`). Expires in **{ssl.get('days_left', 0)}** days.")

    if dns.get("enabled") is not False:
        missing_records = []
        if not dns.get("has_spf"):
            missing_records.append("SPF")
        if not dns.get("has_dmarc"):
            missing_records.append("DMARC")
        if missing_records:
            briefing.append(f"- **DNS Mail Spoofing**: Missing `{'/'.join(missing_records)}` records. Rogue servers can spoof emails using your domain.")
        else:
            briefing.append("- **DNS Mail Spoofing**: Proper SPF and DMARC rules are configured, preventing spoofing attempts.")

    if robots.get("enabled") is not False and robots.get("present"):
        disallowed = robots.get("disallowed", [])
        if disallowed:
            briefing.append(f"- **Information Disclosure**: `robots.txt` exposes {len(disallowed)} disallowed path(s). Verify that admin or config directories are not leaked to crawlers.")

    briefing.append("\n*Click on the chat suggestions below or type a query to ask the AI SOC Analyst for concrete fix scripts.*")
    return "\n".join(briefing)


# ── Gemini Chat Response ──────────────────────────────────────────────────────

def _build_scan_context(scan: dict) -> str:
    """Serialize the most relevant scan fields into a compact context string for Gemini."""
    res      = scan.get("result", {})
    target   = res.get("target", {})
    risk     = res.get("risk", {})
    ports    = res.get("ports", [])
    headers  = res.get("headers", {})
    ssl      = res.get("ssl", {})
    dns      = res.get("dns", {})
    robots   = res.get("robots", {})

    open_ports      = [p for p in ports if p.get("state") == "open"]
    missing_headers = headers.get("missing", [])
    open_ports_str  = ", ".join(str(p['port']) + "/" + p['service'] for p in open_ports) or "None"

    lines = [
        f"Target hostname: {target.get('hostname', 'unknown')}",
        f"Risk level: {risk.get('level', 'unknown')} (score: {risk.get('score', 0)}/100)",
        f"Open ports: {open_ports_str}",
        f"Missing HTTP security headers: {missing_headers or 'None'}",
        f"SSL enabled: {ssl.get('enabled')}, expired: {ssl.get('expired')}, days left: {ssl.get('days_left', 0)}, issuer: {ssl.get('issuer_o', 'unknown')}",
        f"DNS SPF configured: {dns.get('has_spf')}, DMARC configured: {dns.get('has_dmarc')}",
        f"robots.txt present: {robots.get('present')}, disallowed paths: {robots.get('disallowed', [])[:5]}",
    ]
    return "\n".join(lines)


def generate_chat_response(scan: dict, prompt: str, api_key: str | None = None) -> str:
    """
    Generate a security analyst AI response using Gemini.
    Falls back to the local rules-based engine if Gemini is unavailable.
    """
    # ── Try Gemini first ──────────────────────────────────────
    scan_ctx = _build_scan_context(scan)
    system_prompt = (
        "You are an expert AI SOC Security Analyst and penetration tester. "
        "You receive web vulnerability scan results and answer user questions with "
        "precise, actionable advice. Format your response in clean markdown with "
        "headers (###), bullet points, and code blocks where appropriate. "
        "Be concise but thorough. Do not repeat the question back.\n\n"
        "=== SCAN CONTEXT ===\n"
        f"{scan_ctx}\n"
        "=== USER QUESTION ===\n"
        f"{prompt}"
    )

    gemini_response = _call_gemini(system_prompt, api_key=api_key)
    if gemini_response:
        return gemini_response

    # ── Fallback: local rules-based engine ────────────────────
    return _rules_based_response(scan, prompt)


# ── Local Rules-Based Fallback ────────────────────────────────────────────────

def _rules_based_response(scan: dict, prompt: str) -> str:
    """Deterministic rules-based response when Gemini is unavailable."""
    p        = prompt.lower()
    res      = scan.get("result", {})
    target   = res.get("target", {})
    hostname = target.get("hostname", "example.com")

    ports          = res.get("ports", [])
    open_ports     = [x for x in ports if x.get("state") == "open"]
    headers        = res.get("headers", {})
    missing_headers = headers.get("missing", [])
    ssl            = res.get("ssl", {})
    dns            = res.get("dns", {})
    robots         = res.get("robots", {})
    risk           = res.get("risk", {})
    level          = risk.get("level", "LOW")

    if p in ("briefing", "help", "hello", "hi"):
        return generate_briefing(scan)

    if "script" in p or "remediation" in p or "config" in p:
        resp = [f"### [REMEDIATION PLAN] Configuration Script for **{hostname}**\n"]
        resp.append("Here is the custom server policy script tailored to address the discovered vulnerabilities:\n")

        if missing_headers:
            resp.append("#### Part 1: Nginx Configuration (HTTP Security Headers)")
            resp.append("```nginx")
            if "Content-Security-Policy" in missing_headers:
                resp.append("add_header Content-Security-Policy \"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';\" always;")
            if "Strict-Transport-Security" in missing_headers:
                resp.append("add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;")
            if "X-Frame-Options" in missing_headers:
                resp.append("add_header X-Frame-Options \"SAMEORIGIN\" always;")
            if "X-Content-Type-Options" in missing_headers:
                resp.append("add_header X-Content-Type-Options \"nosniff\" always;")
            if "Referrer-Policy" in missing_headers:
                resp.append("add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;")
            if "Permissions-Policy" in missing_headers:
                resp.append("add_header Permissions-Policy \"geolocation=(), microphone=(), camera=()\" always;")
            resp.append("```\n")

        if dns.get("enabled") is not False and (not dns.get("has_spf") or not dns.get("has_dmarc")):
            resp.append("#### Part 2: TXT DNS Records (Email Fraud Prevention)")
            if not dns.get("has_spf"):
                resp.append(f"- **SPF Record**:\n  `@  IN  TXT  \"v=spf1 mx a include:_spf.google.com ~all\"` (Replace with your actual mail host)")
            if not dns.get("has_dmarc"):
                resp.append(f"- **DMARC Record**:\n  `_dmarc.{hostname}.  IN  TXT  \"v=DMARC1; p=quarantine; pct=100; rua=mailto:security-reports@{hostname}\"`")
            resp.append("")

        if ssl.get("enabled") is not False and (ssl.get("expired") or ssl.get("error")):
            resp.append("#### Part 3: Certbot SSL/TLS Renewal")
            resp.append("```bash")
            resp.append(f"sudo certbot --nginx -d {hostname}")
            resp.append("```\n")

        if len(resp) <= 2:
            resp.append("✓ **No vulnerabilities require remediation scripts**. The target asset is aligned with key security baseline rules!")
        return "\n".join(resp)

    if "port" in p or "service" in p:
        if not open_ports:
            return "Port analysis reports that **no public-facing ports** are open. This prevents attackers from scanning or attacking services directly."
        lines = [f"### [PORT SERVICES AUDIT] Target: **{hostname}**\n"]
        for pt in open_ports:
            lines.append(f"- **Port {pt['port']}** running `{pt['service'].upper()}` → `{pt['state'].upper()}`")
        lines.append("\n**Remediation**: Close unused ports via UFW or security groups. Enable fail2ban on SSH.")
        return "\n".join(lines)

    if "header" in p or "csp" in p or "hsts" in p:
        if not missing_headers:
            return "✓ **HTTP Security Headers audit complete**: All critical headers are present."
        lines = [f"### [SECURITY HEADERS] Target: **{hostname}**\n"]
        for mh in missing_headers:
            lines.append(f"- **{mh}**: Missing.")
        return "\n".join(lines)

    if "ssl" in p or "tls" in p or "cert" in p:
        if ssl.get("error"):
            return f"❌ **SSL/TLS handshake failed**: `{ssl.get('error')}`."
        days = ssl.get("days_left", 0)
        return f"### [SSL/TLS STATUS] **{hostname}**\n- Status: {'Healthy' if days > 30 else 'Expiring Soon'}\n- Protocol: `{ssl.get('version', 'unknown')}`\n- Days left: **{days}**"

    if "dns" in p or "spf" in p or "dmarc" in p:
        return (f"### [DNS MAIL SECURITY] **{hostname}**\n"
                f"- SPF: {'✓ CONFIGURED' if dns.get('has_spf') else '❌ MISSING'}\n"
                f"- DMARC: {'✓ CONFIGURED' if dns.get('has_dmarc') else '❌ MISSING'}")

    if "robots" in p:
        disallowed = robots.get("disallowed", [])
        return f"### [ROBOTS.TXT] **{hostname}**\n- Present: {robots.get('present')}\n- Exposed paths: {', '.join(disallowed[:5]) or 'None'}"

    return (f"### [SOC ANALYST AUDIT] Target: **{hostname}**\n\n"
            f"Overall risk posture: **{level}**.\n\n"
            "Top priorities:\n"
            "1. Close unused ports\n"
            "2. Add missing HTTP security headers\n"
            "3. Configure SPF/DMARC DNS records\n\n"
            "*Type: 'briefing', 'ports', 'headers', 'ssl', 'dns', or 'remediation script' for detailed guides.*\n\n"
            "> ℹ️ *Gemini AI not configured. Add `GEMINI_API_KEY` to `.env` for dynamic AI responses.*")
