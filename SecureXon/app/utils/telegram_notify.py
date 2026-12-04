"""
Telegram Threat Notification Utility.
Sends formatted threat alerts to a user's Telegram chat via Bot API.
"""

import logging
import requests

log = logging.getLogger(__name__)

TELEGRAM_API = "https://api.telegram.org/bot{token}/sendMessage"


def send_scan_alert(
    bot_token: str,
    chat_id: str,
    scan_id: int,
    hostname: str,
    score: int,
    risk_level: str,
    hints: list,
    open_ports: list | None = None,
    base_url: str = "http://localhost:5000",
) -> bool:
    """
    Send a formatted Telegram message for a completed high-risk scan.

    Parameters
    ----------
    bot_token  : Telegram Bot token (from @BotFather)
    chat_id    : Telegram Chat/User ID
    scan_id    : SecureXon scan ID
    hostname   : Target hostname
    score      : Risk score (0-100)
    risk_level : 'LOW' | 'MEDIUM' | 'HIGH'
    hints      : List of risk hint strings
    open_ports : List of open port dicts from scanner
    base_url   : Base URL of SecureXon instance for report link

    Returns True if message was sent successfully.
    """
    if not bot_token or not chat_id:
        return False

    # Build risk emoji
    if risk_level == "HIGH":
        emoji = "🚨"
        bar   = "🔴🔴🔴🔴🔴"
    elif risk_level == "MEDIUM":
        emoji = "⚠️"
        bar   = "🟡🟡🟡⬜⬜"
    else:
        emoji = "✅"
        bar   = "🟢🟢⬜⬜⬜"

    # Format open ports line
    if open_ports:
        port_str = ", ".join(
            f"{p.get('port')}/{p.get('service', '?')}"
            for p in open_ports if p.get("state") == "open"
        )[:200] or "None"
    else:
        port_str = "N/A"

    # Format top hints
    hint_lines = "\n".join(f"  • {h}" for h in hints[:5]) or "  • No issues found"

    report_url = f"{base_url}/report/{scan_id}"

    message = (
        f"{emoji} *SecureXon — Scan Alert*\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🎯 *Target:* `{hostname}`\n"
        f"📊 *Risk Level:* *{risk_level}* ({score}/100)\n"
        f"   {bar}\n"
        f"🔌 *Open Ports:* `{port_str}`\n"
        f"⚡ *Key Findings:*\n"
        f"{hint_lines}\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🔗 [View Full Report]({report_url})"
    )

    try:
        resp = requests.post(
            TELEGRAM_API.format(token=bot_token),
            json={
                "chat_id": chat_id,
                "text": message,
                "parse_mode": "Markdown",
                "disable_web_page_preview": False,
            },
            timeout=8,
        )
        if resp.status_code == 200:
            log.info("Telegram alert sent for scan_id=%d target=%s", scan_id, hostname)
            return True
        else:
            log.warning("Telegram API returned %d: %s", resp.status_code, resp.text[:200])
            return False
    except Exception as exc:
        log.error("Failed to send Telegram notification: %s", exc)
        return False


def test_telegram_connection(bot_token: str, chat_id: str) -> dict:
    """
    Send a test message to verify Telegram config.
    Returns dict with ok: bool and error: str | None.
    """
    if not bot_token or not chat_id:
        return {"ok": False, "error": "Bot token and Chat ID are required."}

    try:
        resp = requests.post(
            TELEGRAM_API.format(token=bot_token),
            json={
                "chat_id": chat_id,
                "text": (
                    "✅ *SecureXon — Telegram Connected!*\n\n"
                    "Your Telegram notifications are configured correctly.\n"
                    "You will receive alerts for HIGH and CRITICAL risk scans."
                ),
                "parse_mode": "Markdown",
            },
            timeout=8,
        )
        if resp.status_code == 200:
            return {"ok": True, "error": None}
        data = resp.json()
        return {"ok": False, "error": data.get("description", f"HTTP {resp.status_code}")}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
