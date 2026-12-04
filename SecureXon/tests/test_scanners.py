"""
test_scanners.py — Unit tests for individual scanner modules.

All external I/O (HTTP requests, DNS resolution, socket connections,
SSL handshakes) is mocked — no real network calls are made.
"""

import socket
import pytest
from unittest.mock import patch, MagicMock


# ── headers.py ─────────────────────────────────────────────────────────────

class TestSecurityHeadersScanner:
    """Tests for app/scanners/headers.py :: analyze_security_headers()"""

    from app.scanners.headers import analyze_security_headers

    def test_all_headers_present(self):
        from app.scanners.headers import analyze_security_headers, SECURITY_HEADERS
        http_info = {
            "response_headers": {h: "some-value" for h in SECURITY_HEADERS}
        }
        result = analyze_security_headers(http_info)
        assert len(result["present"]) == len(SECURITY_HEADERS)
        assert len(result["missing"]) == 0
        assert all(d["present"] for d in result["details"])

    def test_all_headers_missing(self):
        from app.scanners.headers import analyze_security_headers, SECURITY_HEADERS
        result = analyze_security_headers({"response_headers": {}})
        assert len(result["missing"]) == len(SECURITY_HEADERS)
        assert len(result["present"]) == 0
        assert all(not d["present"] for d in result["details"])

    def test_partial_headers(self):
        from app.scanners.headers import analyze_security_headers
        http_info = {
            "response_headers": {
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "DENY",
            }
        }
        result = analyze_security_headers(http_info)
        assert "Content-Security-Policy" in result["present"]
        assert "X-Frame-Options" in result["present"]
        assert "Strict-Transport-Security" in result["missing"]

    def test_header_value_captured_in_details(self):
        from app.scanners.headers import analyze_security_headers
        http_info = {
            "response_headers": {"X-Frame-Options": "SAMEORIGIN"}
        }
        result = analyze_security_headers(http_info)
        detail = next(d for d in result["details"] if d["header"] == "X-Frame-Options")
        assert detail["value"] == "SAMEORIGIN"
        assert detail["present"] is True

    def test_long_header_value_truncated(self):
        from app.scanners.headers import analyze_security_headers
        http_info = {
            "response_headers": {"Content-Security-Policy": "x" * 300}
        }
        result = analyze_security_headers(http_info)
        detail = next(d for d in result["details"] if d["header"] == "Content-Security-Policy")
        assert len(detail["value"]) <= 200

    def test_empty_http_info_does_not_crash(self):
        from app.scanners.headers import analyze_security_headers
        result = analyze_security_headers({})
        assert "present" in result
        assert "missing" in result
        assert "details" in result


# ── tech.py ────────────────────────────────────────────────────────────────

class TestTechDetection:
    """Tests for app/scanners/tech.py :: detect_technologies()"""

    def test_server_header_detected(self):
        from app.scanners.tech import detect_technologies
        http_info = {"response_headers": {"Server": "nginx/1.21.0"}, "html_sample": ""}
        result = detect_technologies(http_info)
        assert "Server" in result["from_headers"]
        assert "nginx" in result["from_headers"]["Server"].lower()
        assert any("nginx" in n.lower() for n in result["notes"])

    def test_x_powered_by_php_detected(self):
        from app.scanners.tech import detect_technologies
        http_info = {"response_headers": {"X-Powered-By": "PHP/8.2"}, "html_sample": ""}
        result = detect_technologies(http_info)
        assert "X-Powered-By" in result["from_headers"]
        assert any("PHP" in n for n in result["notes"])

    def test_wordpress_detected_from_html(self):
        from app.scanners.tech import detect_technologies
        http_info = {
            "response_headers": {},
            "html_sample": '<link rel="stylesheet" href="/wp-content/themes/mytheme/style.css">',
        }
        result = detect_technologies(http_info)
        assert "WordPress" in result["from_html"]

    def test_jquery_detected_from_html(self):
        from app.scanners.tech import detect_technologies
        http_info = {
            "response_headers": {},
            "html_sample": '<script src="/assets/jquery.min.js"></script>',
        }
        result = detect_technologies(http_info)
        assert "jQuery" in result["from_html"]

    def test_react_detected_from_html(self):
        from app.scanners.tech import detect_technologies
        http_info = {
            "response_headers": {},
            "html_sample": '<div id="root" data-reactroot=""></div>',
        }
        result = detect_technologies(http_info)
        assert "React" in result["from_html"]

    def test_no_tech_detected_on_bare_page(self):
        from app.scanners.tech import detect_technologies
        http_info = {"response_headers": {}, "html_sample": "<html><body>Hello</body></html>"}
        result = detect_technologies(http_info)
        assert result["from_html"] == []
        assert result["from_headers"] == {}
        assert result["notes"] == []

    def test_from_html_deduplication(self):
        from app.scanners.tech import detect_technologies
        # Both wp-content and wp-includes signal WordPress
        http_info = {
            "response_headers": {},
            "html_sample": "/wp-content/themes/x /wp-includes/js/wp-embed.min.js",
        }
        result = detect_technologies(http_info)
        # Should appear only once
        assert result["from_html"].count("WordPress") == 1


# ── ip_lookup.py ───────────────────────────────────────────────────────────

class TestIpLookup:
    """Tests for app/scanners/ip_lookup.py :: resolve_hostname()"""

    def test_successful_resolution(self):
        from app.scanners.ip_lookup import resolve_hostname
        with patch("socket.gethostbyname", return_value="93.184.216.34"):
            result = resolve_hostname("example.com")
        assert result["hostname"] == "example.com"
        assert result["ip"] == "93.184.216.34"
        assert result["error"] is None

    def test_dns_failure_returns_error_field(self):
        from app.scanners.ip_lookup import resolve_hostname
        with patch("socket.gethostbyname", side_effect=socket.gaierror("NXDOMAIN")):
            result = resolve_hostname("this-does-not-exist.xyz")
        assert result["ip"] is None
        assert result["error"] is not None
        assert "DNS" in result["error"] or "resolve" in result["error"].lower()

    def test_hostname_preserved_in_result(self):
        from app.scanners.ip_lookup import resolve_hostname
        with patch("socket.gethostbyname", return_value="1.2.3.4"):
            result = resolve_hostname("myhost.example.com")
        assert result["hostname"] == "myhost.example.com"


# ── scanners/__init__.py (orchestrator) ───────────────────────────────────

class TestScannerOrchestrator:
    """Smoke-test that the scanner __init__ module can be imported cleanly."""

    def test_import_does_not_crash(self):
        import app.scanners  # noqa: F401 — just check no ImportError


# ── Security headers constant sanity check ─────────────────────────────────

class TestSecurityHeaderConstants:

    def test_required_headers_are_defined(self):
        from app.scanners.headers import SECURITY_HEADERS
        required = {
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Frame-Options",
            "X-Content-Type-Options",
        }
        for h in required:
            assert h in SECURITY_HEADERS, f"Missing required header: {h}"
