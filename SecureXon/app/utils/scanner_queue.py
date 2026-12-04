"""
Background scan queue manager.
Executes scans concurrently in the background and updates SQLite status.
"""

import json
import logging
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from flask import Flask

from ..scanners.ip_lookup import resolve_hostname
from ..scanners.headers import analyze_security_headers
from ..scanners.ports import scan_common_ports
from ..scanners.subdomains import find_subdomains
from ..scanners.directories import brute_directories
from ..scanners.tech import detect_technologies
from ..scanners.ssl_check import check_ssl
from ..scanners.dns_check import check_dns
from ..scanners.robots import check_robots
from ..scanners.whois_check import check_whois
from ..scanners.cve_lookup import lookup_cves
from ..scanners.shodan_check import check_shodan
from ..scanners.cookie_check import check_cookies
from ..scanners.cors_check import check_cors
from .http_client import fetch_url

log = logging.getLogger(__name__)

# Dedicated background thread pool (max 4 concurrent scans)
_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="SecuritryScanWorker")


def submit_scan_job(
    app: Flask,
    scan_id: int,
    user_id: int,
    url: str,
    hostname: str,
    options: dict,
) -> None:
    """Submit a scan task to the background executor."""
    log.info("Queuing scan job for scan_id=%d target=%s", scan_id, hostname)
    # Pass the underlying Flask app object so we can use its context inside the thread
    _executor.submit(_run_scan_task, app, scan_id, user_id, url, hostname, options)


def _update_db_progress(db_path: str, scan_id: int, status: str, progress_msg: str) -> None:
    """Update progress info in result_json and update the status column."""
    try:
        con = sqlite3.connect(db_path, timeout=10.0)
        cur = con.cursor()
        res_json = json.dumps({"status": status, "progress": progress_msg})
        cur.execute(
            "UPDATE scans SET status = ?, result_json = ? WHERE id = ?",
            (status, res_json, scan_id)
        )
        con.commit()
        con.close()
    except Exception as exc:
        log.error("Failed to update intermediate status for scan_id=%d: %s", scan_id, exc)


def _run_scan_task(
    app: Flask,
    scan_id: int,
    user_id: int,
    url: str,
    hostname: str,
    options: dict,
) -> None:
    """Background task executing the actual scans sequentially within application context."""
    with app.app_context():
        cfg = app.config
        db_path = cfg["DB_PATH"]

        do_ports      = bool(options.get("ports", True))
        do_headers    = bool(options.get("headers", True))
        do_tech       = bool(options.get("tech", True))
        do_subdomains = bool(options.get("subdomains", True))
        do_dirs       = bool(options.get("directories", False))
        do_ssl        = bool(options.get("ssl", False))
        do_dns        = bool(options.get("dns", False))
        do_robots     = bool(options.get("robots", False))
        do_whois      = bool(options.get("whois", True))
        do_cve        = bool(options.get("cve", True))
        do_full_ports = bool(options.get("full_ports", False))
        do_cookies    = bool(options.get("cookies", True))
        do_cors       = bool(options.get("cors", True))

        started_at = datetime.utcnow().isoformat() + "Z"
        log.info("Background scan task started: scan_id=%d user_id=%d hostname=%s", scan_id, user_id, hostname)

        try:
            # 1. Host resolution
            _update_db_progress(db_path, scan_id, "running", "RESOLVING TARGET HOST...")
            ip_info = resolve_hostname(hostname)

            # 2. Fetch HTML and headers
            _update_db_progress(db_path, scan_id, "running", "FETCHING HTTP RESPONSE...")
            http_info = fetch_url(url, timeout=cfg["REQUEST_TIMEOUT"], max_retries=cfg["HTTP_MAX_RETRIES"])

            # 3. Detect technologies
            tech_info = {"enabled": False}
            if do_tech:
                _update_db_progress(db_path, scan_id, "running", "DETECTING TECHNOLOGIES...")
                tech_info = detect_technologies(http_info)

            # 4. Analyze security headers
            header_info = {"enabled": False}
            waf_present = None
            if do_headers:
                _update_db_progress(db_path, scan_id, "running", "ANALYZING HTTP HEADERS...")
                header_info = analyze_security_headers(http_info)
                waf_present = header_info.get("waf_detected")

            # 5. Port scanning
            ports_info = {"enabled": False}
            if do_ports:
                _update_db_progress(db_path, scan_id, "running", "PROBING OPEN PORTS...")
                ports_to_scan = cfg["EXTENDED_PORTS"] if do_full_ports else cfg["COMMON_PORTS"]
                ports_info = scan_common_ports(
                    hostname=hostname,
                    ports=ports_to_scan,
                    timeout=cfg["PORT_SCAN_TIMEOUT"],
                    workers=cfg["PORT_SCAN_WORKERS"],
                )

            # 6. Subdomain enumeration
            subdomain_info = {"enabled": False}
            if do_subdomains:
                if waf_present:
                    subdomain_info = {"enabled": True, "error": f"Skipped: {waf_present} WAF detected on target. Active subdomain enumeration disabled."}
                else:
                    _update_db_progress(db_path, scan_id, "running", "ENUMERATING SUBDOMAINS...")
                    subdomain_info = find_subdomains(hostname)

            # 7. Directory brute forcing
            directory_info = {"enabled": False}
            if do_dirs:
                if waf_present:
                    directory_info = {"enabled": True, "error": f"Skipped: {waf_present} WAF detected on target. Active directory discovery disabled."}
                else:
                    _update_db_progress(db_path, scan_id, "running", "BRUTE-FORCING DIRECTORIES...")
                    directory_info = brute_directories(url)

            # 8. SSL check
            ssl_info = {"enabled": False}
            if do_ssl:
                _update_db_progress(db_path, scan_id, "running", "PROBING SSL/TLS CERTIFICATE...")
                ssl_info = check_ssl(hostname)

            # 9. DNS check
            dns_info = {"enabled": False}
            if do_dns:
                _update_db_progress(db_path, scan_id, "running", "QUERYING DNS RECORDS...")
                dns_info = check_dns(hostname)

            # 10. Robots check
            robots_info = {"enabled": False}
            if do_robots:
                _update_db_progress(db_path, scan_id, "running", "PARSING ROBOTS.TXT...")
                robots_info = check_robots(url)

            # 11. Whois lookup
            whois_info = {"enabled": False}
            if do_whois:
                _update_db_progress(db_path, scan_id, "running", "QUERYING WHOIS REGISTRY...")
                whois_info = check_whois(hostname)

            # 12. CVE lookup (runs after tech detection & port scan)
            cve_info = {"enabled": False}
            if do_cve:
                _update_db_progress(db_path, scan_id, "running", "SEARCHING CVE DATABASE...")
                cve_info = lookup_cves(tech_info, ports_info=ports_info)

            # 13. Shodan intelligence
            shodan_key = cfg.get("SHODAN_API_KEY")
            resolved_ip = ip_info.get("ip") if isinstance(ip_info, dict) else None
            _update_db_progress(db_path, scan_id, "running", "QUERYING SHODAN INTELLIGENCE...")
            shodan_info = check_shodan(hostname, resolved_ip, shodan_key)

            # 14. Cookie security check
            cookie_info = {"enabled": False}
            if do_cookies:
                _update_db_progress(db_path, scan_id, "running", "ANALYZING COOKIE SECURITY FLAGS...")
                cookie_info = check_cookies(url)

            # 15. CORS misconfiguration check
            cors_info = {"enabled": False}
            if do_cors:
                _update_db_progress(db_path, scan_id, "running", "SCANNING FOR CORS MISCONFIGURATIONS...")
                cors_info = check_cors(url)

            # Computing risk score
            _update_db_progress(db_path, scan_id, "running", "COMPUTING RISK SCORE...")

            hints, score = [], 100

            if do_headers and isinstance(header_info, dict) and header_info.get("missing"):
                miss = len(header_info["missing"])
                score -= min(45, miss * 8)
                for h in header_info["missing"]:
                    hints.append(f"Missing security header: {h}")

            risky_ports = {21, 23, 445, 3306, 5432, 6379, 27017}
            if do_ports and isinstance(ports_info, list):
                open_risky = [p for p in ports_info if p["state"] == "open" and p["port"] in risky_ports]
                if open_risky:
                    names = ", ".join(p["service"] for p in open_risky)
                    score -= min(35, len(open_risky) * 10)
                    hints.append(f"Risky ports open: {names} — review firewall rules.")

            # SSL/TLS scoring
            if do_ssl and isinstance(ssl_info, dict):
                if not ssl_info.get("ok"):
                    score -= 30
                    hints.append(f"SSL/TLS check failed: {ssl_info.get('error') or 'Could not connect'}")
                else:
                    if ssl_info.get("expired"):
                        score -= 30
                        hints.append("SSL/TLS certificate is expired or invalid.")
                    elif ssl_info.get("days_left") is not None and ssl_info["days_left"] < 15:
                        score -= 10
                        hints.append(f"SSL/TLS certificate expiring soon ({ssl_info['days_left']} days left).")
                    
                    version = ssl_info.get("version")
                    if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                        score -= 15
                        hints.append(f"Outdated SSL/TLS protocol version in use: {version}")

                    # Deep SSL audit weak protocols / ciphers check
                    weak_p = ssl_info.get("weak_protocols") or []
                    if weak_p:
                        score -= min(15, len(weak_p) * 10)
                        hints.append(f"Weak SSL/TLS protocol(s) supported: {', '.join(weak_p)}")
                    weak_c = ssl_info.get("weak_ciphers") or []
                    if weak_c:
                        score -= min(10, len(weak_c) * 5)
                        hints.append(f"Weak SSL/TLS cipher(s) supported/negotiated: {', '.join(weak_c[:3])}")

            # DNS scoring
            if do_dns and isinstance(dns_info, dict) and dns_info.get("ok"):
                if not dns_info.get("has_spf"):
                    score -= 10
                    hints.append("Missing SPF email security DNS record.")
                if not dns_info.get("has_dmarc"):
                    score -= 10
                    hints.append("Missing DMARC email spoofing protection DNS record.")

            # Cookie scoring
            if do_cookies and isinstance(cookie_info, dict) and cookie_info.get("ok"):
                insecure = cookie_info.get("insecure", 0)
                if insecure > 0:
                    score -= min(15, insecure * 3)
                    for c in cookie_info.get("cookies", []):
                        if c.get("issues"):
                            for issue in c["issues"][:2]:
                                hints.append(f"Cookie '{c['name']}': {issue}")

            # CORS scoring
            if do_cors and isinstance(cors_info, dict) and cors_info.get("ok") and cors_info.get("misconfigured"):
                sev = cors_info.get("severity", "none")
                if sev == "critical":
                    score -= 25
                    hints.append("CRITICAL CORS risk: Credential sharing permitted with wildcard/reflected origin.")
                elif sev == "high":
                    score -= 15
                    hints.append("HIGH CORS risk: Origin reflection enables arbitrary domain read access.")
                elif sev == "low":
                    score -= 5
                    hints.append("LOW CORS risk: Public wildcard (*) CORS header detected.")

            server = (http_info.get("response_headers") or {}).get("Server")
            if server:
                hints.append(f"Server banner exposed: {server}")

            if http_info.get("error"):
                hints.append(f"HTTP fetch error: {http_info['error']}")

            score = max(0, min(100, score))
            risk_level = "LOW" if score >= 80 else "MEDIUM" if score >= 50 else "HIGH"

            result = {
                "ok": True,
                "target":     {"url": url, "hostname": hostname, "started_at": started_at},
                "http":       http_info,
                "ip":         ip_info,
                "headers":    header_info,
                "ports":      ports_info,
                "tech":       tech_info,
                "subdomains": subdomain_info,
                "directories":directory_info,
                "ssl":        ssl_info,
                "dns":        dns_info,
                "robots":     robots_info,
                "whois":      whois_info,
                "cve":        cve_info,
                "shodan":     shodan_info,
                "cookies":    cookie_info,
                "cors":       cors_info,
                "risk":       {"score": score, "level": risk_level, "hints": hints[:30]},
            }

            # Write finalized results
            con = sqlite3.connect(db_path, timeout=10.0)
            cur = con.cursor()
            cur.execute("""
                UPDATE scans
                SET risk_score = ?, risk_level = ?, result_json = ?, status = 'completed'
                WHERE id = ?
            """, (score, risk_level, json.dumps(result), scan_id))
            con.commit()
            con.close()
            log.info("Background scan task completed successfully for scan_id=%d target=%s score=%d", scan_id, hostname, score)

            # Retrieve user settings
            from .storage import get_user_by_id
            user = get_user_by_id(db_path, user_id)

            # Send Telegram Notification if configured and risk is high (Score <= 70)
            if user and user.get("telegram_bot_token") and user.get("telegram_chat_id"):
                if score <= 70:
                    try:
                        from .telegram_notify import send_scan_alert
                        base_url = "http://localhost:5000"
                        send_scan_alert(
                            bot_token=user["telegram_bot_token"],
                            chat_id=user["telegram_chat_id"],
                            scan_id=scan_id,
                            hostname=hostname,
                            score=score,
                            risk_level=risk_level,
                            hints=hints[:10],
                            open_ports=ports_info if isinstance(ports_info, list) else None,
                            base_url=base_url
                        )
                    except Exception as tg_err:
                        log.error("Failed to send Telegram alert: %s", tg_err)

            # Send Email Notification
            from ..extensions import mail, _mail_available
            if _mail_available and mail and cfg.get("MAIL_USERNAME"):
                should_notify = True
                if cfg.get("MAIL_NOTIFY_ON_HIGH_RISK") and risk_level != "HIGH":
                    should_notify = False

                if should_notify:
                    try:
                        if user and user.get("email"):
                            from flask import render_template
                            from flask_mail import Message
                            html_content = render_template(
                                "email/scan_report.html",
                                scan_id=scan_id,
                                hostname=hostname,
                                score=score,
                                level=risk_level,
                                hints=hints[:10]
                            )
                            msg = Message(
                                subject=f"[SecureXon] Scan Complete for {hostname} - {risk_level} Risk",
                                recipients=[user["email"]],
                                html=html_content
                            )
                            mail.send(msg)
                            log.info("Notification email sent to %s for scan %d", user["email"], scan_id)
                    except Exception as email_err:
                        log.error("Failed to send scan completion email: %s", email_err)

        except Exception as exc:
            log.error("Background scan task raised an exception for scan_id=%d: %s", scan_id, exc, exc_info=True)
            try:
                con = sqlite3.connect(db_path, timeout=10.0)
                cur = con.cursor()
                err_payload = json.dumps({"status": "failed", "error": f"Internal scan error: {str(exc)}"})
                cur.execute("""
                    UPDATE scans
                    SET risk_score = 0, risk_level = 'HIGH', result_json = ?, status = 'failed'
                    WHERE id = ?
                """, (err_payload, scan_id))
                con.commit()
                con.close()
            except Exception as dberr:
                log.error("Failed to write scan error state to DB: %s", dberr)
