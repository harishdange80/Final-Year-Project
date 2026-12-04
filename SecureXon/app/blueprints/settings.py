"""
Settings blueprint — user profile, API key management, scheduled scans, and scan diff.
"""

import json
import logging
from datetime import datetime
from flask import Blueprint, render_template, request, jsonify, current_app
from flask_login import login_required, current_user

from ..utils.storage import (
    get_user_api_keys, update_user_api_keys,
    get_scheduled_scans, insert_scheduled_scan, delete_scheduled_scan,
    get_scan_by_id, list_scans,
)
from ..utils.validators import normalize_and_validate_url, ssrf_guard_or_raise, sanitize_str

log = logging.getLogger(__name__)
bp = Blueprint("settings", __name__)


# ── Settings Page ──────────────────────────────────────────────────────────

@bp.get("/settings")
@login_required
def settings_page():
    """Render the user settings page."""
    return render_template("settings.html", user=current_user)


# ── API Key Management ─────────────────────────────────────────────────────

@bp.get("/api/settings/keys")
@login_required
def get_keys():
    """Return the user's saved API keys and Telegram settings (masked)."""
    db_path = current_app.config["DB_PATH"]
    keys = get_user_api_keys(db_path, current_user.id)
    # Mask keys for display
    def mask(k):
        if not k:
            return ""
        return k[:6] + "•" * max(0, len(k) - 10) + k[-4:] if len(k) > 10 else "•" * len(k)
    return jsonify({
        "ok": True,
        "gemini_key": mask(keys["gemini_key"]),
        "openai_key": mask(keys["openai_key"]),
        "openrouter_key": mask(keys["openrouter_key"]),
        "telegram_bot_token": mask(keys["telegram_bot_token"]),
        "telegram_chat_id": mask(keys["telegram_chat_id"]),
        "has_gemini": bool(keys["gemini_key"]),
        "has_openai": bool(keys["openai_key"]),
        "has_openrouter": bool(keys["openrouter_key"]),
        "has_telegram_bot_token": bool(keys["telegram_bot_token"]),
        "has_telegram_chat_id": bool(keys["telegram_chat_id"]),
    })


@bp.post("/api/settings/keys")
@login_required
def save_keys():
    """Save the user's API keys and Telegram credentials."""
    data = request.get_json(silent=True) or {}
    db_path = current_app.config["DB_PATH"]
    
    # Retrieve current keys to avoid overwriting masked ones if they weren't edited
    current_keys = get_user_api_keys(db_path, current_user.id)
    
    gemini = sanitize_str(data.get("gemini_key") or "").strip() or None
    openai = sanitize_str(data.get("openai_key") or "").strip() or None
    openrouter = sanitize_str(data.get("openrouter_key") or "").strip() or None
    telegram_bot_token = sanitize_str(data.get("telegram_bot_token") or "").strip() or None
    telegram_chat_id = sanitize_str(data.get("telegram_chat_id") or "").strip() or None

    # Handle masked input preservations
    if gemini and "•" in gemini:
        gemini = current_keys.get("gemini_key")
    if openai and "•" in openai:
        openai = current_keys.get("openai_key")
    if openrouter and "•" in openrouter:
        openrouter = current_keys.get("openrouter_key")
    if telegram_bot_token and "•" in telegram_bot_token:
        telegram_bot_token = current_keys.get("telegram_bot_token")
    if telegram_chat_id and "•" in telegram_chat_id:
        telegram_chat_id = current_keys.get("telegram_chat_id")

    update_user_api_keys(db_path, current_user.id, gemini, openai, telegram_bot_token, telegram_chat_id, openrouter)
    return jsonify({"ok": True, "message": "Settings saved successfully."})


@bp.post("/api/settings/telegram/test")
@login_required
def test_telegram():
    """Send a test Telegram message using user provided settings."""
    data = request.get_json(silent=True) or {}
    db_path = current_app.config["DB_PATH"]
    
    current_keys = get_user_api_keys(db_path, current_user.id)
    
    bot_token = sanitize_str(data.get("telegram_bot_token") or "").strip() or None
    chat_id = sanitize_str(data.get("telegram_chat_id") or "").strip() or None

    # Resolve masked inputs
    if bot_token and "•" in bot_token:
        bot_token = current_keys.get("telegram_bot_token")
    if chat_id and "•" in chat_id:
        chat_id = current_keys.get("telegram_chat_id")

    if not bot_token or not chat_id:
        return jsonify({"ok": False, "error": "Bot Token and Chat ID are required for testing."}), 400

    from ..utils.telegram_notify import test_telegram_connection
    res = test_telegram_connection(bot_token, chat_id)
    return jsonify(res)


# ── Scheduled Scans ────────────────────────────────────────────────────────

@bp.get("/api/schedules")
@login_required
def list_schedules():
    """List all scheduled scans for the current user."""
    db_path = current_app.config["DB_PATH"]
    schedules = get_scheduled_scans(db_path, current_user.id)
    return jsonify({"ok": True, "schedules": schedules})


@bp.post("/api/schedules")
@login_required
def create_schedule():
    """Create a new scheduled scan."""
    data = request.get_json(silent=True) or {}
    raw_url = sanitize_str(data.get("url") or "")
    frequency = data.get("frequency", "daily")
    options = data.get("options") or {}

    if frequency not in ("hourly", "daily", "weekly"):
        return jsonify({"ok": False, "error": "Frequency must be hourly, daily, or weekly."}), 400

    try:
        url, hostname = normalize_and_validate_url(raw_url, max_len=current_app.config["MAX_URL_LENGTH"])
        ssrf_guard_or_raise(hostname)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    from ..utils.scheduler import _compute_next_run
    next_run = _compute_next_run(frequency)

    db_path = current_app.config["DB_PATH"]
    sched_id = insert_scheduled_scan(
        db_path, current_user.id, url, hostname, frequency, options, next_run
    )
    log.info("Scheduled scan created: id=%d user=%d hostname=%s freq=%s",
             sched_id, current_user.id, hostname, frequency)
    return jsonify({"ok": True, "id": sched_id, "next_run_at": next_run})


@bp.delete("/api/schedules/<int:sched_id>")
@login_required
def remove_schedule(sched_id: int):
    """Delete a scheduled scan."""
    db_path = current_app.config["DB_PATH"]
    success = delete_scheduled_scan(db_path, sched_id, current_user.id)
    if success:
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "Schedule not found or access denied."}), 404


# ── Scan Comparison / Diff ─────────────────────────────────────────────────

@bp.get("/api/diff")
@login_required
def scan_diff():
    """
    Compare two scans and return a structured diff.
    Query params: scan_a=<id>&scan_b=<id>
    """
    try:
        id_a = int(request.args.get("scan_a", 0))
        id_b = int(request.args.get("scan_b", 0))
    except (ValueError, TypeError):
        return jsonify({"ok": False, "error": "Invalid scan IDs."}), 400

    db_path = current_app.config["DB_PATH"]
    scan_a = get_scan_by_id(db_path, id_a)
    scan_b = get_scan_by_id(db_path, id_b)

    if not scan_a or not scan_b:
        return jsonify({"ok": False, "error": "One or both scans not found."}), 404
    if scan_a.get("user_id") != current_user.id or scan_b.get("user_id") != current_user.id:
        return jsonify({"ok": False, "error": "Access denied."}), 403
    if scan_a.get("status") != "completed" or scan_b.get("status") != "completed":
        return jsonify({"ok": False, "error": "Both scans must be completed."}), 400

    diff = _build_diff(scan_a, scan_b)
    return jsonify({"ok": True, "diff": diff})


def _build_diff(scan_a: dict, scan_b: dict) -> dict:
    """Build a structured diff between two scan results."""
    ra = scan_a["result"]
    rb = scan_b["result"]

    def port_set(r):
        ports = r.get("ports") or []
        if not isinstance(ports, list):
            return set()
        return {f"{p['port']}/{p.get('service','?')}" for p in ports if p.get("state") == "open"}

    def header_set(r, key):
        h = r.get("headers") or {}
        return set(h.get(key) or [])

    ports_a = port_set(ra)
    ports_b = port_set(rb)

    missing_a = header_set(ra, "missing")
    missing_b = header_set(rb, "missing")

    score_a = (ra.get("risk") or {}).get("score", 0)
    score_b = (rb.get("risk") or {}).get("score", 0)

    return {
        "scan_a": {"id": scan_a["id"], "hostname": scan_a["hostname"],
                   "created_at": scan_a["created_at"], "risk_level": scan_a["risk_level"],
                   "risk_score": score_a},
        "scan_b": {"id": scan_b["id"], "hostname": scan_b["hostname"],
                   "created_at": scan_b["created_at"], "risk_level": scan_b["risk_level"],
                   "risk_score": score_b},
        "score_delta": score_b - score_a,
        "ports": {
            "added":   sorted(ports_b - ports_a),
            "removed": sorted(ports_a - ports_b),
            "same":    sorted(ports_a & ports_b),
        },
        "headers": {
            "now_missing":  sorted(missing_b - missing_a),
            "now_present":  sorted(missing_a - missing_b),
            "still_missing": sorted(missing_a & missing_b),
        },
    }


# ── Report / Print view ────────────────────────────────────────────────────

@bp.get("/report/<int:scan_id>")
@login_required
def report_page(scan_id: int):
    """Render a printable HTML report for a completed scan."""
    db_path = current_app.config["DB_PATH"]
    row = get_scan_by_id(db_path, scan_id)
    if not row:
        return "Scan not found.", 404
    if row.get("user_id") != current_user.id:
        return "Access denied.", 403
    if row.get("status") != "completed":
        return "Scan not completed yet.", 400
    return render_template("report.html", scan=row, result=row["result"])
