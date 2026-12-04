"""
SQLite storage layer.
Handles both scan history and user accounts.
"""

import sqlite3
import json
import logging
from datetime import datetime

log = logging.getLogger(__name__)


# ── Database initialisation ────────────────────────────────────────────────

def init_db(db_path: str) -> None:
    """Create all tables if they don't already exist."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()

    # Users table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            username   TEXT    NOT NULL UNIQUE,
            email      TEXT    NOT NULL UNIQUE,
            password   TEXT    NOT NULL,
            created_at TEXT    NOT NULL
        )
    """)

    # Scans table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER,
            created_at  TEXT    NOT NULL,
            target_url  TEXT    NOT NULL,
            hostname    TEXT    NOT NULL,
            risk_score  INTEGER NOT NULL,
            risk_level  TEXT    NOT NULL,
            result_json TEXT    NOT NULL,
            status      TEXT    NOT NULL DEFAULT 'completed',
            tags        TEXT    NOT NULL DEFAULT '',
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Ensure columns exist in case of upgrade from older version
    for col, defn in [
        ("status", "TEXT NOT NULL DEFAULT 'completed'"),
        ("tags",   "TEXT NOT NULL DEFAULT ''"),
    ]:
        try:
            cur.execute(f"ALTER TABLE scans ADD COLUMN {col} {defn}")
        except sqlite3.OperationalError:
            pass

    # Add gemini_key / openai_key / openrouter_key / telegram fields to users if upgrading
    for col, defn in [
        ("gemini_key", "TEXT"),
        ("openai_key", "TEXT"),
        ("openrouter_key", "TEXT"),
        ("telegram_bot_token", "TEXT"),
        ("telegram_chat_id", "TEXT"),
    ]:
        try:
            cur.execute(f"ALTER TABLE users ADD COLUMN {col} {defn}")
        except sqlite3.OperationalError:
            pass

    # SOC Alerts table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS soc_alerts (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id         INTEGER,
            created_at      TEXT    NOT NULL,
            source_ip       TEXT    NOT NULL,
            attack_type     TEXT    NOT NULL,
            severity        TEXT    NOT NULL,
            mitre_tactic    TEXT    NOT NULL,
            mitre_technique TEXT    NOT NULL,
            log_message     TEXT    NOT NULL,
            status          TEXT    NOT NULL DEFAULT 'new',
            notes           TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # SOC Custom Rules table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS soc_rules (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER,
            created_at  TEXT    NOT NULL,
            name        TEXT    NOT NULL,
            pattern     TEXT    NOT NULL,
            attack_type TEXT    NOT NULL DEFAULT 'Custom Detection',
            severity    TEXT    NOT NULL DEFAULT 'medium',
            mitre_tactic    TEXT NOT NULL DEFAULT 'Initial Access',
            mitre_technique TEXT NOT NULL DEFAULT 'T1190 - Exploit Public-Facing Application',
            enabled     INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Scheduled scans table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scheduled_scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER NOT NULL,
            created_at  TEXT    NOT NULL,
            target_url  TEXT    NOT NULL,
            hostname    TEXT    NOT NULL,
            frequency   TEXT    NOT NULL DEFAULT 'daily',
            options_json TEXT   NOT NULL DEFAULT '{}',
            next_run_at TEXT    NOT NULL,
            last_run_at TEXT,
            enabled     INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Scheduler execution audit log table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scheduler_logs (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at   TEXT    NOT NULL,
            sched_id     INTEGER,
            user_id      INTEGER,
            hostname     TEXT    NOT NULL,
            status       TEXT    NOT NULL DEFAULT 'success',
            scan_id      INTEGER,
            elapsed_ms   INTEGER,
            error        TEXT,
            FOREIGN KEY (sched_id) REFERENCES scheduled_scans(id),
            FOREIGN KEY (user_id)  REFERENCES users(id)
        )
    """)

    con.commit()
    con.close()
    log.info("Database initialised at %s", db_path)


# ── User helpers ───────────────────────────────────────────────────────────

def create_user(db_path: str, username: str, email: str, password_hash: str) -> int:
    """Insert a new user. Returns the new user ID."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute(
        "INSERT INTO users (username, email, password, created_at) VALUES (?, ?, ?, ?)",
        (username.strip(), email.strip().lower(), password_hash,
         datetime.utcnow().isoformat() + "Z"),
    )
    user_id = cur.lastrowid
    con.commit()
    con.close()
    log.info("New user created: %s (id=%s)", username, user_id)
    return user_id


def get_user_by_email(db_path: str, email: str) -> dict | None:
    """Return a user dict by email, or None if not found."""
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    cur.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),))
    row = cur.fetchone()
    con.close()
    return dict(row) if row else None


def get_user_by_id(db_path: str, user_id: int) -> dict | None:
    """Return a user dict by ID, or None if not found."""
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    row = cur.fetchone()
    con.close()
    return dict(row) if row else None


def email_exists(db_path: str, email: str) -> bool:
    """Return True if the email is already registered."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("SELECT 1 FROM users WHERE email = ?", (email.strip().lower(),))
    exists = cur.fetchone() is not None
    con.close()
    return exists


def username_exists(db_path: str, username: str) -> bool:
    """Return True if the username is already taken."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("SELECT 1 FROM users WHERE username = ?", (username.strip(),))
    exists = cur.fetchone() is not None
    con.close()
    return exists


# ── Scan helpers ───────────────────────────────────────────────────────────

def insert_scan(db_path: str, result: dict, user_id: int | None = None) -> None:
    """Store a completed scan result."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("""
        INSERT INTO scans
            (user_id, created_at, target_url, hostname, risk_score, risk_level, result_json, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        user_id,
        datetime.utcnow().isoformat() + "Z",
        result["target"]["url"],
        result["target"]["hostname"],
        int(result["risk"]["score"]),
        result["risk"]["level"],
        json.dumps(result),
        "completed",
    ))
    con.commit()
    con.close()


def insert_pending_scan(db_path: str, target_url: str, hostname: str, user_id: int | None = None) -> int:
    """Insert a pending scan entry, returning its ID."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    created_at = datetime.utcnow().isoformat() + "Z"
    
    # Store initial pending json
    res_json = json.dumps({"status": "pending", "progress": "QUEUED..."})
    
    cur.execute("""
        INSERT INTO scans
            (user_id, created_at, target_url, hostname, risk_score, risk_level, result_json, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        user_id,
        created_at,
        target_url,
        hostname,
        -1,
        "PENDING",
        res_json,
        "pending"
    ))
    scan_id = cur.lastrowid
    con.commit()
    con.close()
    return scan_id


def list_scans(db_path: str, limit: int = 20, user_id: int | None = None) -> list:
    """Return summary rows, optionally filtered to a specific user."""
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    if user_id is not None:
        cur.execute("""
            SELECT id, created_at, target_url, hostname, risk_score, risk_level, status, result_json
            FROM scans WHERE user_id = ?
            ORDER BY id DESC LIMIT ?
        """, (user_id, limit))
    else:
        cur.execute("""
            SELECT id, created_at, target_url, hostname, risk_score, risk_level, status, result_json
            FROM scans ORDER BY id DESC LIMIT ?
        """, (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    con.close()
    return rows


def get_scan_by_id(db_path: str, scan_id: int) -> dict | None:
    """Return a full scan result dict by ID."""
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    cur.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
    row = cur.fetchone()
    con.close()
    if not row:
        return None
    d = dict(row)
    d["result"] = json.loads(d["result_json"])
    return d


def delete_scan(db_path: str, scan_id: int, user_id: int) -> bool:
    """Delete a specific scan row if it belongs to the given user. Returns True if deleted."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("DELETE FROM scans WHERE id = ? AND user_id = ?", (scan_id, user_id))
    rows_affected = cur.rowcount
    con.commit()
    con.close()
    if rows_affected > 0:
        log.info("Scan deleted: id=%d user=%d", scan_id, user_id)
        return True
    return False


def delete_all_scans(db_path: str, user_id: int) -> None:
    """Delete all scans belonging to the given user."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
    con.commit()
    con.close()
    log.info("All scans deleted for user=%d", user_id)


# ── SOC Alerts helpers ─────────────────────────────────────────────────────

def insert_soc_alert(db_path: str, alert: dict, user_id: int | None = None) -> int:
    """Insert a new parsed SOC alert. Returns the ID."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("""
        INSERT INTO soc_alerts
            (user_id, created_at, source_ip, attack_type, severity, mitre_tactic, mitre_technique, log_message, status, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        user_id,
        alert.get("created_at", datetime.utcnow().isoformat() + "Z"),
        alert["source_ip"],
        alert["attack_type"],
        alert["severity"],
        alert["mitre_tactic"],
        alert["mitre_technique"],
        alert["log_message"],
        alert.get("status", "new"),
        alert.get("notes", "")
    ))
    alert_id = cur.lastrowid
    con.commit()
    con.close()
    return alert_id


def get_soc_alerts(db_path: str, user_id: int | None = None) -> list:
    """Return all SOC alerts, optionally filtered to a specific user."""
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    if user_id is not None:
        cur.execute("""
            SELECT * FROM soc_alerts WHERE user_id = ? ORDER BY id DESC
        """, (user_id,))
    else:
        cur.execute("""
            SELECT * FROM soc_alerts ORDER BY id DESC
        """)
    rows = [dict(r) for r in cur.fetchall()]
    con.close()
    return rows


def update_soc_alert_status(db_path: str, alert_id: int, status: str, user_id: int) -> bool:
    """Update status of a specific alert. Returns True if updated."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("""
        UPDATE soc_alerts SET status = ? WHERE id = ? AND user_id = ?
    """, (status, alert_id, user_id))
    rows_affected = cur.rowcount
    con.commit()
    con.close()
    return rows_affected > 0


def update_soc_alert_notes(db_path: str, alert_id: int, notes: str, user_id: int) -> bool:
    """Update notes/AI summaries of a specific alert. Returns True if updated."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("""
        UPDATE soc_alerts SET notes = ? WHERE id = ? AND user_id = ?
    """, (notes, alert_id, user_id))
    rows_affected = cur.rowcount
    con.commit()
    con.close()
    return rows_affected > 0


def clear_soc_alerts(db_path: str, user_id: int) -> None:
    """Delete all SOC alerts for the user."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("DELETE FROM soc_alerts WHERE user_id = ?", (user_id,))
    con.commit()
    con.close()
    log.info("All SOC alerts deleted for user=%d", user_id)


# ── Scan Tags helpers ──────────────────────────────────────────────────────

def update_scan_tags(db_path: str, scan_id: int, tags: str, user_id: int) -> bool:
    """Update the tags for a scan. Tags is a comma-separated string."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("UPDATE scans SET tags = ? WHERE id = ? AND user_id = ?",
                (tags.strip(), scan_id, user_id))
    affected = cur.rowcount
    con.commit()
    con.close()
    return affected > 0


# ── User API Key helpers ───────────────────────────────────────────────────

def update_user_api_keys(db_path: str, user_id: int,
                         gemini_key: str | None, openai_key: str | None,
                         telegram_bot_token: str | None = None, telegram_chat_id: str | None = None,
                         openrouter_key: str | None = None) -> None:
    """Save per-user Gemini / OpenAI / OpenRouter API keys and Telegram settings (encrypted)."""
    from .encryption import encrypt_value
    
    enc_gemini = encrypt_value(gemini_key)
    enc_openai = encrypt_value(openai_key)
    enc_openrouter = encrypt_value(openrouter_key)
    enc_tg_token = encrypt_value(telegram_bot_token)
    enc_tg_chat = encrypt_value(telegram_chat_id)

    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("""
        UPDATE users 
        SET gemini_key = ?, openai_key = ?, openrouter_key = ?, telegram_bot_token = ?, telegram_chat_id = ? 
        WHERE id = ?
    """, (enc_gemini, enc_openai, enc_openrouter, enc_tg_token, enc_tg_chat, user_id))
    con.commit()
    con.close()


def get_user_api_keys(db_path: str, user_id: int) -> dict:
    """Return saved API keys and Telegram settings for a user (decrypted)."""
    from .encryption import decrypt_value

    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    cur.execute("SELECT gemini_key, openai_key, openrouter_key, telegram_bot_token, telegram_chat_id FROM users WHERE id = ?", (user_id,))
    row = cur.fetchone()
    con.close()
    
    if row:
        # Check if openrouter_key column is present in raw row dictionary keys
        has_or = "openrouter_key" in row.keys()
        raw_or = row["openrouter_key"] if has_or else None
        
        return {
            "gemini_key": decrypt_value(row["gemini_key"]),
            "openai_key": decrypt_value(row["openai_key"]),
            "openrouter_key": decrypt_value(raw_or),
            "telegram_bot_token": decrypt_value(row["telegram_bot_token"]),
            "telegram_chat_id": decrypt_value(row["telegram_chat_id"])
        }
    return {
        "gemini_key": None,
        "openai_key": None,
        "openrouter_key": None,
        "telegram_bot_token": None,
        "telegram_chat_id": None
    }


# ── SOC Custom Rules helpers ───────────────────────────────────────────────

def get_soc_rules(db_path: str, user_id: int) -> list:
    """Return all SOC custom rules for a user."""
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    cur.execute("SELECT * FROM soc_rules WHERE user_id = ? ORDER BY id DESC", (user_id,))
    rows = [dict(r) for r in cur.fetchall()]
    con.close()
    return rows


def insert_soc_rule(db_path: str, rule: dict, user_id: int) -> int:
    """Insert a new custom SOC rule. Returns the ID."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("""
        INSERT INTO soc_rules
            (user_id, created_at, name, pattern, attack_type, severity,
             mitre_tactic, mitre_technique, enabled)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        user_id,
        datetime.utcnow().isoformat() + "Z",
        rule["name"],
        rule["pattern"],
        rule.get("attack_type", "Custom Detection"),
        rule.get("severity", "medium"),
        rule.get("mitre_tactic", "Initial Access"),
        rule.get("mitre_technique", "T1190 - Exploit Public-Facing Application"),
        1,
    ))
    rule_id = cur.lastrowid
    con.commit()
    con.close()
    return rule_id


def delete_soc_rule(db_path: str, rule_id: int, user_id: int) -> bool:
    """Delete a custom SOC rule."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("DELETE FROM soc_rules WHERE id = ? AND user_id = ?", (rule_id, user_id))
    affected = cur.rowcount
    con.commit()
    con.close()
    return affected > 0


def toggle_soc_rule(db_path: str, rule_id: int, user_id: int, enabled: bool) -> bool:
    """Enable or disable a custom SOC rule."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("UPDATE soc_rules SET enabled = ? WHERE id = ? AND user_id = ?",
                (1 if enabled else 0, rule_id, user_id))
    affected = cur.rowcount
    con.commit()
    con.close()
    return affected > 0


# ── Scheduled Scans helpers ────────────────────────────────────────────────

def get_scheduled_scans(db_path: str, user_id: int) -> list:
    """Return all scheduled scans for a user."""
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    cur.execute("SELECT * FROM scheduled_scans WHERE user_id = ? ORDER BY id DESC", (user_id,))
    rows = [dict(r) for r in cur.fetchall()]
    con.close()
    return rows


def insert_scheduled_scan(db_path: str, user_id: int, target_url: str,
                           hostname: str, frequency: str, options: dict,
                           next_run_at: str) -> int:
    """Insert a new scheduled scan. Returns the ID."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("""
        INSERT INTO scheduled_scans
            (user_id, created_at, target_url, hostname, frequency, options_json, next_run_at, enabled)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1)
    """, (
        user_id,
        datetime.utcnow().isoformat() + "Z",
        target_url,
        hostname,
        frequency,
        json.dumps(options),
        next_run_at,
    ))
    sched_id = cur.lastrowid
    con.commit()
    con.close()
    return sched_id


def delete_scheduled_scan(db_path: str, sched_id: int, user_id: int) -> bool:
    """Delete a scheduled scan."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("DELETE FROM scheduled_scans WHERE id = ? AND user_id = ?", (sched_id, user_id))
    affected = cur.rowcount
    con.commit()
    con.close()
    return affected > 0


def update_scheduled_scan_last_run(db_path: str, sched_id: int,
                                    last_run_at: str, next_run_at: str) -> None:
    """Update last_run_at and next_run_at after a scheduled scan completes."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("UPDATE scheduled_scans SET last_run_at = ?, next_run_at = ? WHERE id = ?",
                (last_run_at, next_run_at, sched_id))
    con.commit()
    con.close()


def get_due_scheduled_scans(db_path: str, now_iso: str) -> list:
    """Return all enabled scheduled scans whose next_run_at <= now."""
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    cur.execute("""
        SELECT * FROM scheduled_scans
        WHERE enabled = 1 AND next_run_at <= ?
        ORDER BY next_run_at ASC
    """, (now_iso,))
    rows = [dict(r) for r in cur.fetchall()]
    con.close()
    return rows


# ── Scheduler Log helpers ──────────────────────────────────────────────────

def log_scheduler_run(
    db_path: str,
    sched_id: int | None,
    user_id: int | None,
    hostname: str,
    status: str,
    scan_id: int | None = None,
    elapsed_ms: int | None = None,
    error: str | None = None,
) -> None:
    """Record a single APScheduler job execution into the audit log."""
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute("""
        INSERT INTO scheduler_logs
            (created_at, sched_id, user_id, hostname, status, scan_id, elapsed_ms, error)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.utcnow().isoformat() + "Z",
        sched_id,
        user_id,
        hostname,
        status,
        scan_id,
        elapsed_ms,
        error,
    ))
    con.commit()
    con.close()


def get_scheduler_logs(db_path: str, limit: int = 100, user_id: int | None = None) -> list:
    """Return recent scheduler execution log entries."""
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    if user_id is not None:
        cur.execute("""
            SELECT * FROM scheduler_logs
            WHERE user_id = ?
            ORDER BY id DESC LIMIT ?
        """, (user_id, limit))
    else:
        cur.execute("""
            SELECT * FROM scheduler_logs
            ORDER BY id DESC LIMIT ?
        """, (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    con.close()
    return rows
