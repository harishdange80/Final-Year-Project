"""
test_validators.py — Pure unit tests for app/utils/validators.py.
No Flask application context is required.
"""

import socket
import pytest
from unittest.mock import patch, MagicMock

from app.utils.validators import (
    normalize_and_validate_url,
    ssrf_guard_or_raise,
    validate_username,
    validate_email,
    validate_password,
    sanitize_str,
)


# ── normalize_and_validate_url ─────────────────────────────────────────────

class TestNormalizeAndValidateUrl:

    def test_empty_string_raises(self):
        with pytest.raises(ValueError, match="required"):
            normalize_and_validate_url("")

    def test_whitespace_only_raises(self):
        with pytest.raises(ValueError, match="required"):
            normalize_and_validate_url("   ")

    def test_valid_https_url(self):
        url, host = normalize_and_validate_url("https://example.com")
        assert host == "example.com"
        assert url.startswith("https://")

    def test_auto_prepends_https_scheme(self):
        url, host = normalize_and_validate_url("example.com")
        assert url.startswith("https://")
        assert host == "example.com"

    def test_http_scheme_accepted(self):
        url, host = normalize_and_validate_url("http://example.com")
        assert host == "example.com"

    def test_ftp_scheme_rejected(self):
        with pytest.raises(ValueError, match="Only http"):
            normalize_and_validate_url("ftp://example.com")

    def test_fragment_is_stripped(self):
        url, _ = normalize_and_validate_url("https://example.com/page#section")
        assert "#section" not in url

    def test_url_too_long_raises(self):
        long_url = "https://example.com/" + "a" * 3000
        with pytest.raises(ValueError, match="too long"):
            normalize_and_validate_url(long_url, max_len=100)

    def test_credentials_in_url_raises(self):
        with pytest.raises(ValueError, match="Credentials"):
            normalize_and_validate_url("https://user:pass@example.com")

    def test_localhost_raises_at_validation(self):
        with pytest.raises(ValueError, match="localhost"):
            normalize_and_validate_url("http://localhost/admin")

    def test_127_0_0_1_raises(self):
        with pytest.raises(ValueError, match="localhost"):
            normalize_and_validate_url("http://127.0.0.1:8080")

    def test_local_domain_raises(self):
        with pytest.raises(ValueError, match=r"\.local"):
            normalize_and_validate_url("http://myapp.local")

    def test_internal_domain_raises(self):
        with pytest.raises(ValueError, match=r"\.internal"):
            normalize_and_validate_url("http://db.internal")

    def test_returns_hostname_without_port(self):
        _, host = normalize_and_validate_url("https://example.com:8443/path")
        assert host == "example.com"


# ── ssrf_guard_or_raise ────────────────────────────────────────────────────

def _mock_addrinfo(ip: str):
    """Build a getaddrinfo return value for a given IP string."""
    return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, 0))]


class TestSsrfGuard:

    def test_private_10_x_blocked(self):
        with patch("app.utils.validators.socket.getaddrinfo", return_value=_mock_addrinfo("10.0.0.1")):
            with pytest.raises(ValueError, match="private"):
                ssrf_guard_or_raise("internal.corp")

    def test_private_192_168_blocked(self):
        with patch("app.utils.validators.socket.getaddrinfo", return_value=_mock_addrinfo("192.168.1.1")):
            with pytest.raises(ValueError, match="private"):
                ssrf_guard_or_raise("myrouter.home")

    def test_private_172_16_blocked(self):
        with patch("app.utils.validators.socket.getaddrinfo", return_value=_mock_addrinfo("172.16.0.5")):
            with pytest.raises(ValueError, match="private"):
                ssrf_guard_or_raise("internal.host")

    def test_loopback_blocked(self):
        with patch("app.utils.validators.socket.getaddrinfo", return_value=_mock_addrinfo("127.0.0.1")):
            with pytest.raises(ValueError, match="loopback"):
                ssrf_guard_or_raise("localhost")

    def test_link_local_aws_metadata_blocked(self):
        with patch("app.utils.validators.socket.getaddrinfo", return_value=_mock_addrinfo("169.254.169.254")):
            with pytest.raises(ValueError, match="link-local"):
                ssrf_guard_or_raise("metadata.aws")

    def test_public_ip_passes(self):
        """Cloudflare public IP should not raise."""
        with patch("app.utils.validators.socket.getaddrinfo", return_value=_mock_addrinfo("104.21.10.1")):
            ssrf_guard_or_raise("example.com")  # should not raise

    def test_dns_resolution_failure_raises(self):
        with patch("app.utils.validators.socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")):
            with pytest.raises(ValueError, match="Cannot resolve"):
                ssrf_guard_or_raise("nonexistent-domain-xyz.example")

    def test_empty_addrinfo_raises(self):
        with patch("app.utils.validators.socket.getaddrinfo", return_value=[]):
            with pytest.raises(ValueError, match="did not resolve"):
                ssrf_guard_or_raise("ghost.example.com")


# ── validate_username ──────────────────────────────────────────────────────

class TestValidateUsername:

    def test_valid_username(self):
        assert validate_username("alice") == "alice"

    def test_strips_whitespace(self):
        assert validate_username("  bob  ") == "bob"

    def test_too_short_raises(self):
        with pytest.raises(ValueError):
            validate_username("ab")

    def test_too_long_raises(self):
        with pytest.raises(ValueError):
            validate_username("a" * 33)

    def test_special_chars_rejected(self):
        with pytest.raises(ValueError):
            validate_username("user@name")

    def test_underscore_and_hyphen_allowed(self):
        assert validate_username("cool_user-123") == "cool_user-123"

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            validate_username("")


# ── validate_email ─────────────────────────────────────────────────────────

class TestValidateEmail:

    def test_valid_email(self):
        assert validate_email("user@example.com") == "user@example.com"

    def test_uppercased_normalized(self):
        assert validate_email("USER@EXAMPLE.COM") == "user@example.com"

    def test_missing_at_raises(self):
        with pytest.raises(ValueError):
            validate_email("notanemail.com")

    def test_missing_domain_raises(self):
        with pytest.raises(ValueError):
            validate_email("user@")

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            validate_email("")

    def test_too_long_raises(self):
        with pytest.raises(ValueError):
            validate_email("a" * 250 + "@example.com")


# ── validate_password ──────────────────────────────────────────────────────

class TestValidatePassword:

    def test_valid_password(self):
        assert validate_password("SecurePass1!") == "SecurePass1!"

    def test_too_short_raises(self):
        with pytest.raises(ValueError, match="at least 8"):
            validate_password("short")

    def test_too_long_raises(self):
        with pytest.raises(ValueError, match="too long"):
            validate_password("x" * 129)

    def test_mismatch_raises(self):
        with pytest.raises(ValueError, match="do not match"):
            validate_password("GoodPass1!", confirm="DifferentPass1!")

    def test_matching_confirm_passes(self):
        result = validate_password("GoodPass1!", confirm="GoodPass1!")
        assert result == "GoodPass1!"

    def test_empty_raises(self):
        with pytest.raises(ValueError, match="required"):
            validate_password("")


# ── sanitize_str ───────────────────────────────────────────────────────────

class TestSanitizeStr:

    def test_strips_whitespace(self):
        assert sanitize_str("  hello  ") == "hello"

    def test_truncates_to_max_len(self):
        assert sanitize_str("abc", max_len=2) == "ab"

    def test_none_returns_empty(self):
        assert sanitize_str(None) == ""

    def test_empty_string_returns_empty(self):
        assert sanitize_str("") == ""
