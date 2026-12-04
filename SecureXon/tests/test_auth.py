"""
test_auth.py — Integration tests for the authentication API.

Tests /auth/api/signup, /auth/api/login, and /auth/logout
against an in-memory SQLite database.
"""

import json
import pytest


# ── Helpers ────────────────────────────────────────────────────────────────

def signup(client, **overrides):
    payload = {
        "username": "testuser",
        "email": "test@example.com",
        "password": "ValidPass1!",
        "confirm_password": "ValidPass1!",
        **overrides,
    }
    return client.post(
        "/auth/api/signup",
        data=json.dumps(payload),
        content_type="application/json",
    )


def login(client, email="test@example.com", password="ValidPass1!"):
    return client.post(
        "/auth/api/login",
        data=json.dumps({"email": email, "password": password}),
        content_type="application/json",
    )


# ── Signup ─────────────────────────────────────────────────────────────────

class TestSignup:

    def test_valid_signup_returns_201(self, client):
        rv = signup(client)
        assert rv.status_code == 201
        data = rv.get_json()
        assert data["ok"] is True
        assert data["username"] == "testuser"

    def test_duplicate_email_returns_409(self, client):
        signup(client)  # first registration
        rv = signup(client, username="different_user")  # same email
        assert rv.status_code == 409
        data = rv.get_json()
        assert data["ok"] is False
        assert "Email" in data["error"] or "email" in data["error"]

    def test_duplicate_username_returns_409(self, client):
        signup(client)  # first registration
        rv = signup(client, email="other@example.com")  # same username
        assert rv.status_code == 409
        data = rv.get_json()
        assert data["ok"] is False
        assert "Username" in data["error"] or "username" in data["error"]

    def test_weak_password_returns_400(self, client):
        rv = signup(client, password="short", confirm_password="short")
        assert rv.status_code == 400
        data = rv.get_json()
        assert data["ok"] is False

    def test_mismatched_passwords_returns_400(self, client):
        rv = signup(client, password="ValidPass1!", confirm_password="DifferentPass!")
        assert rv.status_code == 400
        data = rv.get_json()
        assert data["ok"] is False

    def test_invalid_email_returns_400(self, client):
        rv = signup(client, email="not-an-email")
        assert rv.status_code == 400

    def test_missing_username_returns_400(self, client):
        rv = signup(client, username="")
        assert rv.status_code == 400

    def test_short_username_returns_400(self, client):
        rv = signup(client, username="ab")
        assert rv.status_code == 400

    def test_empty_body_returns_400(self, client):
        rv = client.post(
            "/auth/api/signup",
            data="{}",
            content_type="application/json",
        )
        assert rv.status_code == 400


# ── Login ──────────────────────────────────────────────────────────────────

class TestLogin:

    def test_valid_login_returns_200(self, client):
        signup(client)  # create user first
        rv = login(client)
        assert rv.status_code == 200
        data = rv.get_json()
        assert data["ok"] is True
        assert data["username"] == "testuser"

    def test_wrong_password_returns_401(self, client):
        signup(client)
        rv = login(client, password="WrongPassword!")
        assert rv.status_code == 401
        data = rv.get_json()
        assert data["ok"] is False
        assert "Invalid" in data["error"]

    def test_nonexistent_email_returns_401(self, client):
        rv = login(client, email="ghost@example.com")
        assert rv.status_code == 401
        data = rv.get_json()
        assert data["ok"] is False
        # Generic message to prevent user enumeration
        assert "Invalid" in data["error"]

    def test_invalid_email_format_returns_400(self, client):
        rv = login(client, email="not-an-email")
        assert rv.status_code == 400

    def test_missing_password_returns_400(self, client):
        rv = client.post(
            "/auth/api/login",
            data=json.dumps({"email": "test@example.com", "password": ""}),
            content_type="application/json",
        )
        assert rv.status_code == 400

    def test_empty_body_returns_400(self, client):
        rv = client.post(
            "/auth/api/login",
            data="{}",
            content_type="application/json",
        )
        assert rv.status_code == 400


# ── Logout ─────────────────────────────────────────────────────────────────

class TestLogout:

    def test_logout_redirects_unauthenticated_to_login(self, client):
        rv = client.get("/auth/logout")
        # Flask-Login redirects to login page when not authenticated
        assert rv.status_code in (302, 401)

    def test_logout_authenticated_user_redirects(self, client):
        signup(client)
        login(client)
        rv = client.get("/auth/logout")
        assert rv.status_code == 302
        # Should redirect toward login page
        assert "login" in rv.headers.get("Location", "").lower()

    def test_dashboard_requires_auth(self, client):
        rv = client.get("/dashboard")
        assert rv.status_code == 302  # redirect to login
