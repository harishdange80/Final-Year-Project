"""
Blueprints for Tier 1 (L1) SOC Console.
Handles alert loading, log uploads, mock generation, alert status updates,
and AI-based incident triage summaries.
"""

import logging
import sqlite3
import requests
from flask import Blueprint, render_template, request, jsonify, current_app
from flask_login import login_required, current_user

from ..utils.storage import (
    insert_soc_alert,
    get_soc_alerts,
    update_soc_alert_status,
    update_soc_alert_notes,
    clear_soc_alerts,
    get_soc_rules,
    insert_soc_rule,
    delete_soc_rule,
    toggle_soc_rule,
    get_user_api_keys,
)
from ..utils.soc_engine import analyze_log_data, generate_mock_logs
from ..utils.analyst_engine import _call_gemini

log = logging.getLogger(__name__)
bp = Blueprint("soc", __name__)


@bp.route("/soc")
@login_required
def dashboard():
    """Render the main SOC Console page."""
    return render_template("soc.html", user=current_user)


@bp.route("/api/soc/alerts", methods=["GET"])
@login_required
def get_alerts():
    """Retrieve all parsed security alerts for the current user."""
    try:
        db_path = current_app.config["DB_PATH"]
        alerts = get_soc_alerts(db_path, user_id=current_user.id)
        return jsonify({"success": True, "alerts": alerts})
    except Exception as e:
        log.error("Failed to fetch SOC alerts: %s", str(e))
        return jsonify({"success": False, "error": str(e)}), 500


@bp.route("/api/soc/alerts/upload", methods=["POST"])
@login_required
def upload_logs():
    """Parse uploaded logs, analyze for threats, and save alerts."""
    try:
        logs_text = ""
        # Check if file was uploaded
        if "file" in request.files:
            file = request.files["file"]
            if file.filename != "":
                logs_text = file.read().decode("utf-8", errors="ignore")
        else:
            # Check for raw logs in request json/form
            data = request.get_json(silent=True) or {}
            logs_text = data.get("logs", "")

        if not logs_text.strip():
            return jsonify({"success": False, "error": "No logs content found"}), 400

        db_path = current_app.config["DB_PATH"]
        alerts = analyze_log_data(logs_text, db_path, current_user.id)

        inserted_count = 0
        for alert in alerts:
            insert_soc_alert(db_path, alert, user_id=current_user.id)
            inserted_count += 1

        log.info("Successfully ingested logs: generated %d alerts for user %s", inserted_count, current_user.username)
        return jsonify({"success": True, "alerts_found": inserted_count})
    except Exception as e:
        log.error("Failed to upload/parse logs: %s", str(e))
        return jsonify({"success": False, "error": str(e)}), 500


@bp.route("/api/soc/alerts/mock", methods=["POST"])
@login_required
def load_mock_alerts():
    """Generate and insert mock attack logs into the database."""
    try:
        db_path = current_app.config["DB_PATH"]
        mock_logs = generate_mock_logs()
        alerts = analyze_log_data(mock_logs, db_path, current_user.id)

        inserted_count = 0
        for alert in alerts:
            insert_soc_alert(db_path, alert, user_id=current_user.id)
            inserted_count += 1

        log.info("Generated %d mock alerts for user %s", inserted_count, current_user.username)
        return jsonify({"success": True, "alerts_found": inserted_count})
    except Exception as e:
        log.error("Failed to generate mock alerts: %s", str(e))
        return jsonify({"success": False, "error": str(e)}), 500


@bp.route("/api/soc/alerts/<int:alert_id>/status", methods=["POST"])
@login_required
def update_status(alert_id):
    """Update triage status of a specific alert."""
    try:
        data = request.get_json() or {}
        new_status = data.get("status")
        if new_status not in ["new", "in_progress", "resolved", "false_positive", "escalated"]:
            return jsonify({"success": False, "error": "Invalid status value"}), 400

        db_path = current_app.config["DB_PATH"]
        updated = update_soc_alert_status(db_path, alert_id, new_status, user_id=current_user.id)
        
        if updated:
            return jsonify({"success": True, "message": "Alert status updated"})
        return jsonify({"success": False, "error": "Alert not found or access denied"}), 404
    except Exception as e:
        log.error("Failed to update alert status: %s", str(e))
        return jsonify({"success": False, "error": str(e)}), 500


@bp.route("/api/soc/alerts/clear", methods=["POST"])
@login_required
def clear_all():
    """Clear all alerts in the user's history."""
    try:
        db_path = current_app.config["DB_PATH"]
        clear_soc_alerts(db_path, user_id=current_user.id)
        return jsonify({"success": True, "message": "Alert queue cleared"})
    except Exception as e:
        log.error("Failed to clear alerts: %s", str(e))
        return jsonify({"success": False, "error": str(e)}), 500


@bp.route("/api/soc/alerts/<int:alert_id>/summarize", methods=["POST"])
@login_required
def summarize_alert(alert_id):
    """Use Gemini or OpenAI to summarize log message and generate remediation playbook."""
    try:
        db_path = current_app.config["DB_PATH"]
        
        # Retrieve the alert
        con = sqlite3_connect(db_path)
        con.row_factory = sqlite3.Row
        cur = con.cursor()
        cur.execute("SELECT * FROM soc_alerts WHERE id = ? AND user_id = ?", (alert_id, current_user.id))
        row = cur.fetchone()
        con.close()
        
        if not row:
            return jsonify({"success": False, "error": "Alert not found"}), 404
        
        alert = dict(row)
        
        # Check if notes/AI summary already exist
        if alert.get("notes") and alert["notes"].startswith("### "):
            return jsonify({"success": True, "summary": alert["notes"]})

        # Fetch keys from database (profile settings), fallback to app config
        user_keys = get_user_api_keys(db_path, current_user.id)
        gemini_key = user_keys.get("gemini_key") or current_app.config.get("GEMINI_API_KEY")
        openai_key = user_keys.get("openai_key") or current_app.config.get("OPENAI_API_KEY")
        
        summary = ""
        prompt = (
            f"You are a Senior Security Operations Center (SOC) Analyst investigating an alert.\n"
            f"Host under scan: securitry-local-server\n"
            f"Alert Type: {alert['attack_type']}\n"
            f"Severity Level: {alert['severity'].upper()}\n"
            f"MITRE ATT&CK Mapping: {alert['mitre_technique']} ({alert['mitre_tactic']})\n"
            f"Offending Web Server Log Line:\n\"\"\"\n{alert['log_message']}\n\"\"\"\n\n"
            f"Please structure your response in beautiful, clean markdown:\n"
            f"1. ### Incident Summary\n   Describe what the attacker tried to do in natural language (1-2 sentences).\n"
            f"2. ### Triage Verdict\n   Provide an L1 triage assessment (True Positive / False Positive) with reasoning (1-2 sentences).\n"
            f"3. ### Action Playbook (Remediation)\n   Provide clear, bulleted commands or configurations (e.g. iptables/ufw block commands, Nginx changes) to mitigate this threat."
        )

        if gemini_key:
            try:
                # Query Gemini API via our central utility engine (Interactions API / header auth)
                gemini_response = _call_gemini(prompt, api_key=gemini_key)
                if gemini_response:
                    summary = gemini_response
                else:
                    summary = "### ❌ Gemini API Error\nFailed to retrieve a response from the Gemini API. Please check server logs for details."
            except Exception as e:
                summary = f"**Error contacting Gemini API:** {str(e)}"
                
        elif openai_key:
            # Query OpenAI API
            url = "https://api.openai.com/v1/chat/completions"
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {openai_key}"
            }
            data = {
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.2
            }
            try:
                response = requests.post(url, headers=headers, json=data, timeout=12)
                if response.status_code == 200:
                    res_json = response.json()
                    summary = res_json['choices'][0]['message']['content']
                else:
                    summary = f"**Error querying OpenAI API (HTTP {response.status_code}):** {response.text}"
            except Exception as e:
                summary = f"**Error contacting OpenAI API:** {str(e)}"
        
        else:
            # Local fallback summary if no keys are provided
            summary = generate_local_fallback_summary(alert)

        # Save generated summary to database notes
        update_soc_alert_notes(db_path, alert_id, summary, user_id=current_user.id)
        return jsonify({"success": True, "summary": summary})

    except Exception as e:
        log.error("Failed to generate AI summary: %s", str(e))
        return jsonify({"success": False, "error": str(e)}), 500


def sqlite3_connect(db_path: str):
    """Thread-safe sqlite3 helper."""
    return sqlite3.connect(db_path)


def generate_local_fallback_summary(alert: dict) -> str:
    """Generate a realistic static analysis playbook when no LLM API key is configured."""
    attack = alert["attack_type"]
    ip = alert["source_ip"]
    mitre = alert["mitre_technique"]
    
    remediation_guides = {
        "SQL Injection Attempt": (
            f"1. **IP Blocking:** Drop all packets from `{ip}` immediately using iptables:\n"
            f"   ```bash\n   sudo iptables -A INPUT -s {ip} -j DROP\n   ```\n"
            f"2. **Code Remediation:** Parameterize all SQL statements. Never concatenate user input into queries.\n"
            f"3. **WAF Rule:** Enable OWASP Core Rule Set (CRS) SQLi rules on Nginx/Cloudflare."
        ),
        "Cross-Site Scripting (XSS)": (
            f"1. **Input Encoding:** HTML-encode all dynamic parameters before rendering them in the browser.\n"
            f"2. **Content Security Policy (CSP):** Implement strict CSP headers in Nginx to block inline scripts:\n"
            f"   ```nginx\n   add_header Content-Security-Policy \"default-src 'self'; script-src 'self'\";\n   ```"
        ),
        "Path Traversal Attempt": (
            f"1. **Access Isolation:** Block the IP `{ip}`:\n"
            f"   ```bash\n   sudo ufw deny from {ip}\n   ```\n"
            f"2. **Path Sanitization:** Use `os.path.basename` in Python or reject paths containing `..` or `/` before reading files."
        ),
        "Active Reconnaissance / Directory Fuzzing": (
            f"1. **Rate Limiting:** Enable dynamic rate limiting in Nginx via `limit_req_zone`.\n"
            f"2. **IP Temp Ban:** Block `{ip}` for 24 hours if directory scanning exceeds 5 requests per minute."
        ),
        "Suspicious Activity (Web Fuzzing)": (
            f"1. **Scan Mitigation:** Implement a 404 rate-limiting trigger to block scanners using `fail2ban`.\n"
            f"2. **Sensitive Files Check:** Ensure configuration directories (`.git`, `.env`) are inaccessible by returning a 403 instead of 404."
        )
    }
    
    # Default fallback
    remediation = remediation_guides.get(
        attack, 
        f"1. **Block IP:** Drop `{ip}` connections.\n2. **Review Code:** Inspect logs for this endpoint and patch parsing vulnerabilities."
    )
    
    # Check if there is a specific brute force alert
    if "Brute Force" in attack:
        remediation = (
            f"1. **Account Protection:** Block IP `{ip}` to prevent brute force login amplification:\n"
            f"   ```bash\n   sudo fail2ban-client set apache-auth banip {ip}\n   ```\n"
            f"2. **MFA & Lockout:** Enable account lockouts after 5 consecutive failed logins and implement rate limiting on the `/auth/login` route."
        )

    return (
        f"### Incident Summary\n"
        f"The source IP `{ip}` made suspicious web requests that triggered detection rules for **{attack}**.\n\n"
        f"### Triage Verdict\n"
        f"**True Positive (High Confidence).** The request contains signatures of malicious activity matching MITRE {mitre}.\n\n"
        f"### Action Playbook (Remediation)\n"
        f"{remediation}\n\n"
        f"> ℹ️ *Note: This is a static playbook. Configure `GEMINI_API_KEY` or `OPENAI_API_KEY` in your `.env` to activate dynamic, context-aware AI incident analysis.*"
    )


# ── SOC Custom Rules CRUD ──────────────────────────────────────────────────

@bp.route("/api/soc/rules", methods=["GET"])
@login_required
def list_rules():
    """List all custom detection rules for the current user."""
    try:
        db_path = current_app.config["DB_PATH"]
        rules = get_soc_rules(db_path, user_id=current_user.id)
        return jsonify({"success": True, "rules": rules})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@bp.route("/api/soc/rules", methods=["POST"])
@login_required
def create_rule():
    """Create a new custom detection rule."""
    try:
        data = request.get_json(silent=True) or {}
        name = (data.get("name") or "").strip()
        pattern = (data.get("pattern") or "").strip()
        if not name or not pattern:
            return jsonify({"success": False, "error": "Name and pattern are required."}), 400

        # Validate regex
        import re
        try:
            re.compile(pattern)
        except re.error as exc:
            return jsonify({"success": False, "error": f"Invalid regex pattern: {exc}"}), 400

        db_path = current_app.config["DB_PATH"]
        rule_id = insert_soc_rule(db_path, {
            "name": name,
            "pattern": pattern,
            "attack_type": data.get("attack_type", "Custom Detection"),
            "severity": data.get("severity", "medium"),
            "mitre_tactic": data.get("mitre_tactic", "Initial Access"),
            "mitre_technique": data.get("mitre_technique", "T1190 - Exploit Public-Facing Application"),
        }, user_id=current_user.id)
        return jsonify({"success": True, "id": rule_id})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@bp.route("/api/soc/rules/<int:rule_id>", methods=["DELETE"])
@login_required
def remove_rule(rule_id: int):
    """Delete a custom detection rule."""
    try:
        db_path = current_app.config["DB_PATH"]
        success = delete_soc_rule(db_path, rule_id, user_id=current_user.id)
        if success:
            return jsonify({"success": True})
        return jsonify({"success": False, "error": "Rule not found."}), 404
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@bp.route("/api/soc/rules/<int:rule_id>/toggle", methods=["POST"])
@login_required
def toggle_rule(rule_id: int):
    """Enable or disable a custom detection rule."""
    try:
        data = request.get_json(silent=True) or {}
        enabled = bool(data.get("enabled", True))
        db_path = current_app.config["DB_PATH"]
        success = toggle_soc_rule(db_path, rule_id, user_id=current_user.id, enabled=enabled)
        if success:
            return jsonify({"success": True})
        return jsonify({"success": False, "error": "Rule not found."}), 404
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500
