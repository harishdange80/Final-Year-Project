"""
Configuration for Securitry.
Reads sensitive values from .env via python-dotenv.
"""

import os
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
LOGS_DIR = os.path.join(BASE_DIR, "logs")

load_dotenv(os.path.join(BASE_DIR, ".env"))


class Config:
    """Base configuration shared across all environments."""

    # Security
    SECRET_KEY: str = os.environ.get("SECRET_KEY", "dev-fallback-change-in-production")
    WTF_CSRF_ENABLED: bool = True
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Lax"

    # Database
    DB_PATH: str = os.environ.get("DB_PATH", os.path.join(INSTANCE_DIR, "securexon.sqlite3"))

    # AI Integration Keys
    GEMINI_API_KEY: str | None = os.environ.get("GEMINI_API_KEY")
    OPENAI_API_KEY: str | None = os.environ.get("OPENAI_API_KEY")
    OPENROUTER_API_KEY: str | None = os.environ.get("OPENROUTER_API_KEY")
    SHODAN_API_KEY: str | None = os.environ.get("SHODAN_API_KEY")
    NVD_API_KEY: str | None = os.environ.get("NVD_API_KEY")

    # Flask internals
    JSON_SORT_KEYS: bool = False

    # Rate limiting
    SCAN_RATE_LIMIT: str = f"{os.environ.get('SCAN_RATE_LIMIT', '12')} per minute"
    RATELIMIT_STORAGE_URI: str = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    DEFAULT_LIMITS: list = ["60 per minute"]

    # HTTP client
    REQUEST_TIMEOUT: tuple = (4, 10)
    MAX_URL_LENGTH: int = 2048
    HTTP_MAX_RETRIES: int = 2

    # Port scanner — common ports (default scan)
    PORT_SCAN_TIMEOUT: float = float(os.environ.get("PORT_SCAN_TIMEOUT", "1.5"))
    PORT_SCAN_WORKERS: int = int(os.environ.get("PORT_SCAN_WORKERS", "100"))
    COMMON_PORTS: dict = {
        21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
        3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
        8080: "HTTP-ALT", 8443: "HTTPS-ALT", 27017: "MongoDB",
    }
    # Extended port list (full scan option)
    EXTENDED_PORTS: dict = {
        21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS",
        69: "TFTP", 79: "Finger", 80: "HTTP", 110: "POP3", 111: "RPC",
        119: "NNTP", 123: "NTP", 135: "MSRPC", 137: "NetBIOS", 139: "NetBIOS",
        143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
        465: "SMTPS", 514: "Syslog", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
        1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 2049: "NFS",
        2181: "Zookeeper", 2375: "Docker", 2376: "Docker-TLS",
        3000: "HTTP-DEV", 3306: "MySQL", 3389: "RDP", 4000: "HTTP-DEV",
        5000: "HTTP-DEV", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM",
        6379: "Redis", 6443: "K8s-API", 7001: "WebLogic",
        8080: "HTTP-ALT", 8443: "HTTPS-ALT", 8888: "HTTP-ALT",
        9000: "HTTP-ALT", 9200: "Elasticsearch", 9300: "Elasticsearch",
        27017: "MongoDB", 27018: "MongoDB", 50000: "SAP",
    }

    # Email / SMTP (for scan completion notifications)
    MAIL_SERVER: str = os.environ.get("MAIL_SERVER", "smtp.gmail.com")
    MAIL_PORT: int = int(os.environ.get("MAIL_PORT", "587"))
    MAIL_USE_TLS: bool = os.environ.get("MAIL_USE_TLS", "true").lower() == "true"
    MAIL_USERNAME: str | None = os.environ.get("MAIL_USERNAME")
    MAIL_PASSWORD: str | None = os.environ.get("MAIL_PASSWORD")
    MAIL_DEFAULT_SENDER: str = os.environ.get("MAIL_DEFAULT_SENDER", "noreply@securitry.app")
    MAIL_NOTIFY_ON_HIGH_RISK: bool = os.environ.get("MAIL_NOTIFY_ON_HIGH_RISK", "false").lower() == "true"


class DevelopmentConfig(Config):
    DEBUG: bool = True
    SESSION_COOKIE_SECURE: bool = False
    WTF_CSRF_ENABLED: bool = False


class ProductionConfig(Config):
    DEBUG: bool = False
    SESSION_COOKIE_SECURE: bool = True
    WTF_CSRF_ENABLED: bool = True


class TestingConfig(Config):
    TESTING: bool = True
    WTF_CSRF_ENABLED: bool = False
    DB_PATH: str = ":memory:"


config_map = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}


def get_config():
    """Return the correct config class based on FLASK_ENV."""
    env = os.environ.get("FLASK_ENV", "development").lower()
    return config_map.get(env, DevelopmentConfig)
