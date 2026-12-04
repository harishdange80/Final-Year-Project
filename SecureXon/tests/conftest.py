"""
conftest.py — shared pytest fixtures for all Securitry tests.

The Flask app is created with FLASK_ENV=testing, which activates TestingConfig:
  - DB_PATH = ":memory:"  (isolated SQLite per test)
  - WTF_CSRF_ENABLED = False
  - TESTING = True
"""

import os
import json
import pytest

# Point to the testing environment BEFORE importing the app factory.
os.environ.setdefault("FLASK_ENV", "testing")

from app import create_app  # noqa: E402


# ── Test user credentials ──────────────────────────────────────────────────

TEST_USER = {
    "username": "testoperator",
    "email": "test@securitry.local",
    "password": "TestPass123!",
    "confirm_password": "TestPass123!",
}


# ── App + client fixtures ──────────────────────────────────────────────────

@pytest.fixture(scope="function")
def app():
    """
    Create a fresh Flask application with in-memory SQLite for each test.

    Configuration overrides applied on top of TestingConfig:
      - RATELIMIT_ENABLED = False   — prevents 429s in rapid test runs
      - WTF_CSRF_ENABLED  = False   — already off in TestingConfig; explicit for clarity
      - SECRET_KEY set explicitly   — ensures session signing works offline
    """
    flask_app = create_app()
    flask_app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False,
        RATELIMIT_ENABLED=False,
        SECRET_KEY="pytest-secret-not-for-production",
    )
    yield flask_app


@pytest.fixture(scope="function")
def client(app):
    """Unauthenticated test client with session persistence."""
    with app.test_client() as c:
        yield c


@pytest.fixture(scope="function")
def auth_client(app):
    """
    Test client that has already signed up and logged in as TEST_USER.
    Returns the FlaskClient directly; the session cookie is preserved
    across all requests made through this client within the same test.
    """
    with app.test_client() as c:
        # Register the test user (201) — or 409 if it somehow already exists
        rv = c.post(
            "/auth/api/signup",
            data=json.dumps(TEST_USER),
            content_type="application/json",
        )
        assert rv.status_code in (201, 409), (
            f"Signup failed unexpectedly: {rv.status_code} {rv.data}"
        )

        # Ensure we are logged in (signup auto-logs-in, but be explicit)
        c.post(
            "/auth/api/login",
            data=json.dumps({
                "email": TEST_USER["email"],
                "password": TEST_USER["password"],
            }),
            content_type="application/json",
        )
        yield c
