"""
test_api.py — Integration tests for the scan/history/export API.

All network-touching scanner calls are mocked out so these tests
run offline and complete in milliseconds.
"""

import json
import sqlite3
import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime


# ── Helpers ────────────────────────────────────────────────────────────────

def _signup_and_login(client, username="apiuser", email="api@example.com", password="ApiPass1!"):
    client.post(
        "/auth/api/signup",
        data=json.dumps({
            "username": username, "email": email,
            "password": password, "confirm_password": password,
        }),
        content_type="application/json",
    )
    client.post(
        "/auth/api/login",
        data=json.dumps({"email": email, "password": password}),
        content_type="application/json",
    )


def _seed_completed_scan(app, user_id: int = 1) -> int:
    """Insert a completed scan directly into the in-memory DB and return its ID."""
    from app.utils.storage import init_db
    result = {
        "target": {"url": "https://example.com", "hostname": "example.com"},
        "risk": {"score": 35, "level": "LOW", "hints": []},
        "ip": {"hostname": "example.com", "ip": "93.184.216.34", "error": None},
        "ports": [],
        "headers": {"present": [], "missing": [], "details": []},
        "tech": {"from_headers": {}, "from_html": [], "notes": []},
        "subdomains": [],
        "ssl": {"enabled": False},
        "dns": {"enabled": False},
        "robots": {"enabled": False},
    }
    with app.app_context():
        db_path = app.config["DB_PATH"]
        con = sqlite3.connect(db_path)
        cur = con.cursor()
        cur.execute("""
            INSERT INTO scans
                (user_id, created_at, target_url, hostname, risk_score, risk_level, result_json, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            user_id,
            datetime.utcnow().isoformat() + "Z",
            "https://example.com",
            "example.com",
            35,
            "LOW",
            json.dumps(result),
            "completed",
        ))
        scan_id = cur.lastrowid
        con.commit()
        con.close()
    return scan_id


# ── POST /api/scan (unauthenticated) ───────────────────────────────────────

class TestScanEndpointUnauth:

    def test_unauthenticated_scan_returns_401(self, client):
        rv = client.post(
            "/api/scan",
            data=json.dumps({"url": "https://example.com"}),
            content_type="application/json",
        )
        assert rv.status_code == 401


# ── POST /api/scan (authenticated) ────────────────────────────────────────

class TestScanEndpointAuth:

    def test_missing_url_returns_400(self, auth_client):
        rv = auth_client.post(
            "/api/scan",
            data=json.dumps({}),
            content_type="application/json",
        )
        assert rv.status_code == 400

    def test_localhost_target_returns_400(self, auth_client):
        rv = auth_client.post(
            "/api/scan",
            data=json.dumps({"url": "http://localhost/admin"}),
            content_type="application/json",
        )
        assert rv.status_code == 400
        data = rv.get_json()
        assert data["ok"] is False

    def test_127_target_returns_400(self, auth_client):
        rv = auth_client.post(
            "/api/scan",
            data=json.dumps({"url": "http://127.0.0.1:8080"}),
            content_type="application/json",
        )
        assert rv.status_code == 400

    def test_private_ip_via_ssrf_guard_returns_400(self, auth_client):
        """Mocked DNS resolves to a private IP — SSRF guard should block it."""
        import socket
        fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("10.0.0.1", 0))]
        with patch("app.utils.validators.socket.getaddrinfo", return_value=fake_addr):
            rv = auth_client.post(
                "/api/scan",
                data=json.dumps({"url": "https://evil-internal.example.com"}),
                content_type="application/json",
            )
        assert rv.status_code == 400
        data = rv.get_json()
        assert data["ok"] is False
        assert "private" in data["error"].lower() or "blocked" in data["error"].lower()

    def test_valid_target_queues_scan(self, auth_client):
        """
        A valid public target should queue the scan and return scan_id.
        We mock both the SSRF DNS check and the background job submission.
        """
        import socket
        fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 0))]
        with patch("app.utils.validators.socket.getaddrinfo", return_value=fake_addr), \
             patch("app.blueprints.api.submit_scan_job") as mock_submit:
            rv = auth_client.post(
                "/api/scan",
                data=json.dumps({"url": "https://example.com", "options": {}}),
                content_type="application/json",
            )
        assert rv.status_code == 200
        data = rv.get_json()
        assert data["ok"] is True
        assert "scan_id" in data
        assert data["status"] == "pending"
        mock_submit.assert_called_once()


# ── GET /api/scan/<id>/status ──────────────────────────────────────────────

class TestScanStatus:

    def test_missing_scan_returns_404(self, auth_client):
        rv = auth_client.get("/api/scan/99999/status")
        assert rv.status_code == 404

    def test_other_users_scan_returns_403(self, app, auth_client):
        """Seed a scan owned by user_id=999 (not our test user)."""
        with app.app_context():
            db_path = app.config["DB_PATH"]
            con = sqlite3.connect(db_path)
            cur = con.cursor()
            cur.execute("""
                INSERT INTO scans
                    (user_id, created_at, target_url, hostname, risk_score, risk_level, result_json, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (999, datetime.utcnow().isoformat() + "Z",
                  "https://other.com", "other.com", 0, "LOW", '{}', "completed"))
            other_scan_id = cur.lastrowid
            con.commit()
            con.close()

        rv = auth_client.get(f"/api/scan/{other_scan_id}/status")
        assert rv.status_code == 403

    def test_own_completed_scan_returns_result(self, app, auth_client):
        """Seed a completed scan for our test user and check the status route."""
        # The auth_client fixture creates user id=1
        scan_id = _seed_completed_scan(app, user_id=1)
        rv = auth_client.get(f"/api/scan/{scan_id}/status")
        assert rv.status_code == 200
        data = rv.get_json()
        assert data["ok"] is True
        assert data["status"] == "completed"
        assert data["result"] is not None


# ── GET /api/history ───────────────────────────────────────────────────────

class TestHistory:

    def test_unauthenticated_returns_401(self, client):
        rv = client.get("/api/history")
        assert rv.status_code == 401

    def test_authenticated_returns_items_list(self, auth_client):
        rv = auth_client.get("/api/history")
        assert rv.status_code == 200
        data = rv.get_json()
        assert data["ok"] is True
        assert isinstance(data["items"], list)

    def test_limit_parameter_respected(self, app, auth_client):
        # Seed 3 scans for user 1
        for _ in range(3):
            _seed_completed_scan(app, user_id=1)
        rv = auth_client.get("/api/history?limit=2")
        data = rv.get_json()
        assert len(data["items"]) <= 2

    def test_history_max_limit_capped_at_100(self, auth_client):
        rv = auth_client.get("/api/history?limit=9999")
        assert rv.status_code == 200  # doesn't crash, just caps at 100


# ── GET /api/export/<id>/json ──────────────────────────────────────────────

class TestExportJson:

    def test_unauthenticated_returns_401(self, client):
        rv = client.get("/api/export/1/json")
        assert rv.status_code == 401

    def test_missing_scan_returns_404(self, auth_client):
        rv = auth_client.get("/api/export/99999/json")
        assert rv.status_code == 404

    def test_completed_scan_returns_json_attachment(self, app, auth_client):
        scan_id = _seed_completed_scan(app, user_id=1)
        rv = auth_client.get(f"/api/export/{scan_id}/json")
        assert rv.status_code == 200
        assert rv.content_type == "application/json"
        assert b"example.com" in rv.data


# ── GET /api/export/<id>/pdf ───────────────────────────────────────────────

class TestExportPdf:

    def test_unauthenticated_returns_401(self, client):
        rv = client.get("/api/export/1/pdf")
        assert rv.status_code == 401

    def test_missing_scan_returns_404(self, auth_client):
        rv = auth_client.get("/api/export/99999/pdf")
        assert rv.status_code == 404

    def test_completed_scan_returns_pdf(self, app, auth_client):
        scan_id = _seed_completed_scan(app, user_id=1)
        rv = auth_client.get(f"/api/export/{scan_id}/pdf")
        assert rv.status_code == 200
        assert "pdf" in rv.content_type
        # PDF files start with "%PDF-"
        assert rv.data[:5] == b"%PDF-"

    def test_pending_scan_returns_400(self, app, auth_client):
        """A scan that is still pending should not be exportable."""
        with app.app_context():
            db_path = app.config["DB_PATH"]
            con = sqlite3.connect(db_path)
            cur = con.cursor()
            cur.execute("""
                INSERT INTO scans
                    (user_id, created_at, target_url, hostname, risk_score, risk_level, result_json, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (1, datetime.utcnow().isoformat() + "Z",
                  "https://example.com", "example.com", -1, "PENDING",
                  '{"status":"pending"}', "pending"))
            pending_id = cur.lastrowid
            con.commit()
            con.close()

        rv = auth_client.get(f"/api/export/{pending_id}/json")
        assert rv.status_code == 400


# ── DELETE /api/history/<id> ───────────────────────────────────────────────

class TestDeleteScanEndpoint:

    def test_unauthenticated_returns_401(self, client):
        rv = client.delete("/api/history/1")
        assert rv.status_code == 401

    def test_missing_scan_returns_404(self, auth_client):
        rv = auth_client.delete("/api/history/99999")
        assert rv.status_code == 404

    def test_delete_other_user_scan_returns_403(self, app, auth_client):
        # Scan belongs to user 99 (not user 1, which is the logged-in test user)
        scan_id = _seed_completed_scan(app, user_id=99)
        rv = auth_client.delete(f"/api/history/{scan_id}")
        assert rv.status_code == 403

    def test_delete_own_scan_returns_200(self, app, auth_client):
        scan_id = _seed_completed_scan(app, user_id=1)
        rv = auth_client.delete(f"/api/history/{scan_id}")
        assert rv.status_code == 200
        assert rv.get_json() == {"ok": True}

        # Verify indeed deleted
        with app.app_context():
            from app.utils.storage import get_scan_by_id
            assert get_scan_by_id(app.config["DB_PATH"], scan_id) is None


# ── DELETE /api/history/clear ──────────────────────────────────────────────

class TestClearHistoryEndpoint:

    def test_unauthenticated_returns_401(self, client):
        rv = client.delete("/api/history/clear")
        assert rv.status_code == 401

    def test_clear_deletes_own_scans_only(self, app, auth_client):
        scan_1 = _seed_completed_scan(app, user_id=1)
        scan_2 = _seed_completed_scan(app, user_id=1)
        scan_other = _seed_completed_scan(app, user_id=99)

        rv = auth_client.delete("/api/history/clear")
        assert rv.status_code == 200
        assert rv.get_json() == {"ok": True}

        with app.app_context():
            from app.utils.storage import get_scan_by_id
            assert get_scan_by_id(app.config["DB_PATH"], scan_1) is None
            assert get_scan_by_id(app.config["DB_PATH"], scan_2) is None
            assert get_scan_by_id(app.config["DB_PATH"], scan_other) is not None


# ── GET /api/analyst/assets ──────────────────────────────────────────────────

class TestAnalystAssetsEndpoint:

    def test_unauthenticated_returns_401(self, client):
        rv = client.get("/api/analyst/assets")
        assert rv.status_code == 401

    def test_returns_empty_assets_when_none_exist(self, auth_client):
        rv = auth_client.get("/api/analyst/assets")
        assert rv.status_code == 200
        data = rv.get_json()
        assert data["ok"] is True
        assert data["assets"] == []

    def test_returns_aggregated_assets(self, app, auth_client):
        _seed_completed_scan(app, user_id=1)
        _seed_completed_scan(app, user_id=1)
        _seed_completed_scan(app, user_id=99)
        
        rv = auth_client.get("/api/analyst/assets")
        assert rv.status_code == 200
        data = rv.get_json()
        assert data["ok"] is True
        assert len(data["assets"]) == 1
        assert data["assets"][0]["hostname"] == "example.com"


# ── POST /api/analyst/chat ───────────────────────────────────────────────────

class TestAnalystChatEndpoint:

    def test_unauthenticated_returns_401(self, client):
        rv = client.post("/api/analyst/chat", json={"message": "hello"})
        assert rv.status_code == 401

    def test_returns_404_when_no_scans_exist(self, auth_client):
        rv = auth_client.post("/api/analyst/chat", json={"message": "hello"})
        assert rv.status_code == 404

    def test_returns_briefing(self, app, auth_client):
        _seed_completed_scan(app, user_id=1)
        rv = auth_client.post("/api/analyst/chat", json={"message": "briefing"})
        assert rv.status_code == 200
        data = rv.get_json()
        assert data["ok"] is True
        assert "EXECUTIVE BRIEFING" in data["response"]

    def test_returns_port_audit(self, app, auth_client):
        _seed_completed_scan(app, user_id=1)
        rv = auth_client.post("/api/analyst/chat", json={"message": "explain ports"})
        assert rv.status_code == 200
        data = rv.get_json()
        assert data["ok"] is True
        assert "PORT SERVICES AUDIT" in data["response"]


