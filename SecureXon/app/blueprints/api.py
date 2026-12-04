"""
API blueprint — all scan endpoints, history, and export.
Rate-limited per-IP to prevent abuse.
"""

import json
import io
import time
import logging
from datetime import datetime
from flask import Blueprint, request, jsonify, current_app, send_file, Response
from flask_login import login_required, current_user

from ..extensions import limiter
from ..utils.validators import normalize_and_validate_url, ssrf_guard_or_raise, sanitize_str
from ..utils.storage import (insert_pending_scan, list_scans, get_scan_by_id,
                              delete_scan, delete_all_scans, update_scan_tags,
                              get_user_api_keys)
from ..utils.scanner_queue import submit_scan_job
from ..utils.analyst_engine import generate_briefing, generate_chat_response

log = logging.getLogger(__name__)

bp = Blueprint("api", __name__, url_prefix="/api")


# ── Scan ───────────────────────────────────────────────────────────────────

@bp.post("/scan")
@login_required
@limiter.limit("12 per minute")
def scan():
    """
    Run a full security scan against a target URL.
    Requires authentication. Rate-limited to 12/min per IP.
    """
    payload = request.get_json(silent=True) or {}
    raw_url = sanitize_str(payload.get("url") or "")

    opts = payload.get("options") or {}

    # Validate and guard against SSRF (synchronously, to reject bad inputs immediately)
    try:
        url, hostname = normalize_and_validate_url(
            raw_url, max_len=current_app.config["MAX_URL_LENGTH"]
        )
        ssrf_guard_or_raise(hostname)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    # Insert scan in 'pending' status
    db_path = current_app.config["DB_PATH"]
    try:
        scan_id = insert_pending_scan(db_path, url, hostname, user_id=current_user.id)
    except Exception as exc:
        log.error("Failed to insert pending scan to DB: %s", exc)
        return jsonify({"ok": False, "error": "Database error while queueing scan."}), 500

    # Submit job to the background thread pool
    submit_scan_job(current_app._get_current_object(), scan_id, current_user.id, url, hostname, opts)

    log.info("Scan queued user=%s target=%s scan_id=%d", current_user.id, hostname, scan_id)
    return jsonify({"ok": True, "scan_id": scan_id, "status": "pending"})


@bp.get("/scan/<int:scan_id>/status")
@login_required
def scan_status(scan_id: int):
    """Retrieve status, progress, and results for a given scan."""
    row = get_scan_by_id(current_app.config["DB_PATH"], scan_id)
    if not row:
        return jsonify({"ok": False, "error": "Scan not found."}), 404
    if row.get("user_id") is not None and row["user_id"] != current_user.id:
        return jsonify({"ok": False, "error": "Access denied."}), 403

    status = row.get("status", "completed")
    res = row.get("result", {})

    return jsonify({
        "ok": True,
        "scan_id": scan_id,
        "status": status,
        "progress": res.get("progress") if status in ("pending", "running") else None,
        "error": res.get("error") if status == "failed" else None,
        "result": res if status == "completed" else None
    })


@bp.get("/scan/<int:scan_id>/stream")
@login_required
def scan_stream(scan_id: int):
    """SSE endpoint — streams scan progress events until completion."""
    row = get_scan_by_id(current_app.config["DB_PATH"], scan_id)
    if not row:
        return jsonify({"ok": False, "error": "Scan not found."}), 404
    if row.get("user_id") is not None and row["user_id"] != current_user.id:
        return jsonify({"ok": False, "error": "Access denied."}), 403

    db_path = current_app.config["DB_PATH"]

    def _event_stream():
        while True:
            r = get_scan_by_id(db_path, scan_id)
            if not r:
                yield f"data: {json.dumps({'status': 'error', 'error': 'Scan not found'})}\n\n"
                break
            status = r.get("status", "completed")
            res = r.get("result", {})
            payload = {"status": status}
            if status in ("pending", "running"):
                payload["progress"] = res.get("progress", "SCANNING...")
            elif status == "completed":
                payload["result"] = res
            elif status == "failed":
                payload["error"] = res.get("error", "Scan failed.")
            yield f"data: {json.dumps(payload)}\n\n"
            if status in ("completed", "failed"):
                break
            time.sleep(1.2)

    return Response(
        _event_stream(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        }
    )


@bp.post("/scan/<int:scan_id>/tags")
@login_required
def set_scan_tags(scan_id: int):
    """Update the tags for a scan."""
    row = get_scan_by_id(current_app.config["DB_PATH"], scan_id)
    if not row:
        return jsonify({"ok": False, "error": "Scan not found."}), 404
    if row.get("user_id") != current_user.id:
        return jsonify({"ok": False, "error": "Access denied."}), 403
    data = request.get_json(silent=True) or {}
    tags = sanitize_str(data.get("tags") or "")[:200]
    update_scan_tags(current_app.config["DB_PATH"], scan_id, tags, current_user.id)
    return jsonify({"ok": True})


@bp.get("/quota")
@login_required
def quota():
    """Return the user's current rate-limit quota info."""
    # Flask-Limiter doesn't expose remaining easily; return the configured limit
    limit_str = current_app.config.get("SCAN_RATE_LIMIT", "12 per minute")
    return jsonify({"ok": True, "limit": limit_str})


# ── History ─────────────────────────────────────────────────────────────────

@bp.get("/history")
@login_required
def history():
    """Return the current user's scan history with brief module summaries."""
    limit = min(int(request.args.get("limit", 20)), 100)
    items = list_scans(current_app.config["DB_PATH"], limit=limit, user_id=current_user.id)

    # Extract brief summary from result_json for each completed scan
    for item in items:
        raw = item.pop("result_json", None)
        item["brief"] = {}
        if item.get("status") == "completed" and raw:
            try:
                res = json.loads(raw)
                # CVE count
                cve = res.get("cve") or {}
                findings = cve.get("findings") or []
                cve_total = sum(len(f.get("cves", [])) for f in findings)
                item["brief"]["cve_count"] = cve_total

                # Security headers
                hdrs = res.get("headers") or {}
                item["brief"]["headers_present"] = len(hdrs.get("present") or [])
                item["brief"]["headers_missing"] = len(hdrs.get("missing") or [])

                # Open ports
                ports = res.get("ports") or []
                if isinstance(ports, list):
                    item["brief"]["open_ports"] = sum(1 for p in ports if p.get("state") == "open")
                else:
                    item["brief"]["open_ports"] = None

                # Subdomains found
                subs = res.get("subdomains") or []
                if isinstance(subs, list):
                    item["brief"]["subdomains"] = len(subs)
                else:
                    item["brief"]["subdomains"] = None

            except Exception:
                pass  # brief stays empty dict on parse error

    return jsonify({"ok": True, "items": items})


@bp.delete("/history/<int:scan_id>")
@login_required
def delete_scan_endpoint(scan_id: int):
    """Delete a specific scan from history."""
    db_path = current_app.config["DB_PATH"]
    row = get_scan_by_id(db_path, scan_id)
    if not row:
        return jsonify({"ok": False, "error": "Scan not found."}), 404
    if row.get("user_id") is not None and row["user_id"] != current_user.id:
        return jsonify({"ok": False, "error": "Access denied."}), 403

    success = delete_scan(db_path, scan_id, current_user.id)
    if success:
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "Failed to delete scan."}), 500


@bp.delete("/history/clear")
@login_required
def clear_history_endpoint():
    """Clear all scans from history for the current user."""
    db_path = current_app.config["DB_PATH"]
    delete_all_scans(db_path, current_user.id)
    return jsonify({"ok": True})



# ── Export ───────────────────────────────────────────────────────────────────

@bp.get("/export/<int:scan_id>/json")
@login_required
def export_json(scan_id: int):
    """Export a scan result as a downloadable JSON file."""
    row = get_scan_by_id(current_app.config["DB_PATH"], scan_id)
    if not row:
        return jsonify({"ok": False, "error": "Scan not found."}), 404

    if row.get("status") != "completed":
        return jsonify({"ok": False, "error": "Scan is not completed."}), 400

    payload = json.dumps(row["result"], indent=2)
    buf = io.BytesIO(payload.encode("utf-8"))
    filename = f"scan_{scan_id}_{row['hostname']}.json"
    return send_file(buf, mimetype="application/json",
                     as_attachment=True, download_name=filename)


@bp.get("/export/<int:scan_id>/pdf")
@login_required
def export_pdf(scan_id: int):
    """Export a scan result as a formatted PDF report."""
    row = get_scan_by_id(current_app.config["DB_PATH"], scan_id)
    if not row:
        return jsonify({"ok": False, "error": "Scan not found."}), 404

    if row.get("status") != "completed":
        return jsonify({"ok": False, "error": "Scan is not completed."}), 400

    try:
        pdf_bytes = _build_pdf(row)
        buf = io.BytesIO(pdf_bytes)
        filename = f"securexon_report_{scan_id}_{row['hostname']}.pdf"
        return send_file(buf, mimetype="application/pdf",
                         as_attachment=True, download_name=filename)
    except Exception as exc:
        log.error("PDF generation failed for scan %d: %s", scan_id, exc)
        return jsonify({"ok": False, "error": "PDF generation failed."}), 500


def _build_pdf(row: dict) -> bytes:
    """Build a simple PDF report using reportlab."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.enums import TA_LEFT

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    result = row["result"]
    risk = result.get("risk", {})
    target = result.get("target", {})

    DARK  = colors.HexColor("#050a0f")
    CYAN  = colors.HexColor("#00d4ff")
    GREEN = colors.HexColor("#00ff88")
    RED   = colors.HexColor("#ff3860")
    WARN  = colors.HexColor("#ffb800")
    GREY  = colors.HexColor("#4a7a9b")

    risk_color = {"LOW": GREEN, "MEDIUM": WARN, "HIGH": RED}.get(risk.get("level", ""), GREY)

    h1 = ParagraphStyle("h1", parent=styles["Heading1"], textColor=CYAN, fontSize=18, spaceAfter=4)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], textColor=CYAN, fontSize=12, spaceBefore=14, spaceAfter=4)
    normal = ParagraphStyle("n", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#c8e6f5"))
    mono = ParagraphStyle("m", parent=styles["Code"], fontSize=8, textColor=GREY)

    story = [
        Paragraph("SecureXon — Security Scan Report", h1),
        Paragraph(f"Target: <b>{target.get('hostname', '')}</b>", normal),
        Paragraph(f"URL: {target.get('url', '')}", mono),
        Paragraph(f"Scanned: {row.get('created_at', '')}", mono),
        Spacer(1, 0.3*cm),
        Paragraph(f"Risk Level: <b>{risk.get('level', '—')}</b>  |  Score: {risk.get('score', '—')}/100", h2),
    ]

    if risk.get("hints"):
        story.append(Paragraph("Findings", h2))
        for h in risk["hints"]:
            story.append(Paragraph(f"• {h}", normal))

    # Ports table
    ports = result.get("ports")
    if isinstance(ports, list) and ports:
        story.append(Paragraph("Port Scan", h2))
        data = [["Port", "Service", "State"]]
        for p in ports:
            data.append([str(p["port"]), p["service"], p["state"].upper()])
        t = Table(data, colWidths=[2*cm, 5*cm, 3*cm])
        port_row_styles = [
            ("BACKGROUND", (0,0), (-1,0), DARK),
            ("TEXTCOLOR",  (0,0), (-1,0), CYAN),
            ("FONTSIZE",   (0,0), (-1,-1), 8),
            ("TEXTCOLOR",  (0,1), (-1,-1), colors.HexColor("#c8e6f5")),
            ("GRID",       (0,0), (-1,-1), 0.25, GREY),
        ]
        alt_colors = [colors.HexColor("#0d1a26"), colors.HexColor("#0c1624")]
        for idx in range(1, len(data)):
            port_row_styles.append(("BACKGROUND", (0, idx), (-1, idx), alt_colors[idx % 2]))
        t.setStyle(TableStyle(port_row_styles))
        story.append(t)

    # Headers
    headers = result.get("headers", {})
    if isinstance(headers, dict) and headers.get("details"):
        story.append(Paragraph("Security Headers", h2))
        data = [["Header", "Present", "Note"]]
        for d in headers["details"]:
            data.append([d["header"], "✓" if d["present"] else "✗", d["why"]])
        t = Table(data, colWidths=[6*cm, 1.5*cm, 9*cm])
        hdr_row_styles = [
            ("BACKGROUND", (0,0), (-1,0), DARK),
            ("TEXTCOLOR",  (0,0), (-1,0), CYAN),
            ("FONTSIZE",   (0,0), (-1,-1), 7),
            ("TEXTCOLOR",  (0,1), (-1,-1), colors.HexColor("#c8e6f5")),
            ("GRID",       (0,0), (-1,-1), 0.25, GREY),
        ]
        for idx in range(1, len(data)):
            hdr_row_styles.append(("BACKGROUND", (0, idx), (-1, idx), alt_colors[idx % 2]))
        t.setStyle(TableStyle(hdr_row_styles))
        story.append(t)

    # Cookie Security Flags
    cookies = result.get("cookies", {})
    if isinstance(cookies, dict) and cookies.get("cookies"):
        story.append(Paragraph("Cookie Security Flags", h2))
        data = [["Cookie Name", "Secure", "HttpOnly", "SameSite", "Vulnerability Issues"]]
        for c in cookies["cookies"]:
            issues_str = ", ".join(c.get("issues", [])) or "None"
            data.append([
                c["name"],
                "YES" if c.get("secure") else "NO",
                "YES" if c.get("http_only") else "NO",
                c.get("samesite") or "None",
                issues_str
            ])
        t = Table(data, colWidths=[3.5*cm, 1.5*cm, 1.5*cm, 2*cm, 8*cm])
        cookie_row_styles = [
            ("BACKGROUND", (0,0), (-1,0), DARK),
            ("TEXTCOLOR",  (0,0), (-1,0), CYAN),
            ("FONTSIZE",   (0,0), (-1,-1), 7),
            ("TEXTCOLOR",  (0,1), (-1,-1), colors.HexColor("#c8e6f5")),
            ("GRID",       (0,0), (-1,-1), 0.25, GREY),
        ]
        for idx in range(1, len(data)):
            cookie_row_styles.append(("BACKGROUND", (0, idx), (-1, idx), alt_colors[idx % 2]))
        t.setStyle(TableStyle(cookie_row_styles))
        story.append(t)

    # CORS configuration
    cors = result.get("cors", {})
    if isinstance(cors, dict) and cors.get("ok"):
        story.append(Paragraph("CORS Configuration Status", h2))
        issues_str = ", ".join(cors.get("issues", [])) or "None"
        data = [
            ["Allow Origin", cors.get("allow_origin") or "None/Not set"],
            ["Allow Credentials", "TRUE" if cors.get("allow_credentials") else "FALSE"],
            ["Severity Rating", cors.get("severity", "none").upper()],
            ["Identified Issues", issues_str]
        ]
        t = Table(data, colWidths=[4*cm, 12.5*cm])
        cors_row_styles = [
            ("FONTSIZE",   (0,0), (-1,-1), 8),
            ("TEXTCOLOR",  (0,0), (-1,-1), colors.HexColor("#c8e6f5")),
            ("GRID",       (0,0), (-1,-1), 0.25, GREY),
        ]
        for idx in range(len(data)):
            cors_row_styles.append(("BACKGROUND", (0, idx), (-1, idx), alt_colors[idx % 2]))
        t.setStyle(TableStyle(cors_row_styles))
        story.append(t)

    doc.build(story)
    return buf.getvalue()


# ── SOC Analyst API ──────────────────────────────────────────────────────────

@bp.get("/analyst/assets")
@login_required
def analyst_assets():
    """Retrieve unique scanned hostnames (assets) for the current user."""
    db_path = current_app.config["DB_PATH"]
    scans = list_scans(db_path, limit=1000, user_id=current_user.id)
    assets_dict = {}
    for s in scans:
        host = s.get("hostname")
        if not host:
            continue
        # Only aggregate completed scans that have risk parameters
        if s.get("risk_score") is None:
            continue
        if host not in assets_dict:
            assets_dict[host] = {
                "hostname": host,
                "url": s["target_url"],
                "last_scanned": s["created_at"],
                "risk_score": s["risk_score"],
                "risk_level": s["risk_level"],
                "scan_id": s["id"]
            }
    return jsonify({"ok": True, "assets": list(assets_dict.values())})


@bp.post("/analyst/chat")
@login_required
def analyst_chat():
    """Interact with the SOC Security Analyst regarding a scan."""
    data = request.get_json(silent=True) or {}
    scan_id = data.get("scan_id")
    hostname = data.get("hostname")
    message = (data.get("message") or "").strip()
    
    db_path = current_app.config["DB_PATH"]
    scan = None
    
    if scan_id:
        scan = get_scan_by_id(db_path, int(scan_id))
    elif hostname:
        scans = list_scans(db_path, limit=1000, user_id=current_user.id)
        latest_for_host = [s for s in scans if s["hostname"] == hostname]
        if latest_for_host:
            scan = get_scan_by_id(db_path, latest_for_host[0]["id"])
    else:
        # Default to the most recent scan
        scans = list_scans(db_path, limit=1, user_id=current_user.id)
        if scans:
            scan = get_scan_by_id(db_path, scans[0]["id"])
            
    if not scan:
        return jsonify({"ok": False, "error": "No scan data found. Please run a scan first."}), 404
        
    if scan.get("user_id") is not None and scan["user_id"] != current_user.id:
        return jsonify({"ok": False, "error": "Access denied."}), 403
        
    # Fetch keys from database (profile settings), fallback to app config
    user_keys = get_user_api_keys(db_path, current_user.id)
    gemini_key = user_keys.get("gemini_key") or current_app.config.get("GEMINI_API_KEY")

    # Process message
    if not message or message.lower() == "briefing":
        response = generate_briefing(scan)
    else:
        response = generate_chat_response(scan, message, api_key=gemini_key)
        
    return jsonify({"ok": True, "response": response})
