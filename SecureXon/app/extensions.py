"""
Flask extension singletons.
Initialised in create_app() to avoid circular imports.
"""

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
try:
    from flask_mail import Mail
    mail = Mail()
    _mail_available = True
except ImportError:
    mail = None  # type: ignore
    _mail_available = False

import os

# Rate limiter — key function uses real client IP; supports Redis storage in production
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
    default_limits=["100 per day", "20 per minute"]
)

# Login manager — handles session-based authentication
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "warning"

# CSRF protection
csrf = CSRFProtect()
