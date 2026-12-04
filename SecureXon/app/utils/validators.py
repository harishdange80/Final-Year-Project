"""
Input validation and SSRF protection helpers.
All public functions raise ValueError with a human-readable message on failure.
"""

import re
import socket
import ipaddress
import logging
from urllib.parse import urlparse, urlunparse

log = logging.getLogger(__name__)

# Username: 3-32 chars, alphanumeric + underscore/hyphen
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\-]{3,32}$")
# Email: simple RFC-compatible check
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
# Password: at least 8 chars
PASSWORD_MIN_LEN = 8


def normalize_and_validate_url(raw: str, max_len: int = 2048) -> tuple[str, str]:
    """
    Validate and normalise a URL string.

    Returns (normalised_url, hostname).
    Raises ValueError with a safe message if the URL is invalid.
    """
    if not raw or not raw.strip():
        raise ValueError("URL is required.")

    raw = raw.strip()

    if len(raw) > max_len:
        raise ValueError("URL is too long.")

    # Auto-prepend scheme if missing
    if "://" not in raw:
        raw = "https://" + raw

    parsed = urlparse(raw)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs are supported.")

    if not parsed.netloc:
        raise ValueError("URL is missing a hostname.")

    if "@" in parsed.netloc:
        raise ValueError("Credentials embedded in URLs are not allowed.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Cannot extract hostname from URL.")

    hn_lower = hostname.lower()
    if hn_lower in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("Scanning localhost is not permitted.")

    if hn_lower.endswith(".local") or hn_lower.endswith(".internal"):
        raise ValueError("Scanning .local / .internal domains is not permitted.")

    # Strip fragment, keep everything else
    cleaned = urlunparse(parsed._replace(fragment=""))
    return cleaned, hostname


def parse_raw_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse raw host strings if they represent an IP directly (including decimal or hex representations)."""
    # 1. Standard IP format
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # 2. Decimal IP (e.g. 2130706433 for 127.0.0.1)
    if host.isdigit():
        try:
            return ipaddress.ip_address(int(host))
        except ValueError:
            pass
    # 3. Hex IP (e.g. 0x7f000001 for 127.0.0.1)
    if host.lower().startswith("0x"):
        try:
            return ipaddress.ip_address(int(host, 16))
        except ValueError:
            pass
    return None


def _check_ip_properties(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, hostname: str, ip_str: str) -> None:
    """Check IP properties and raise ValueError if it falls into private/reserved/loopback ranges."""
    if ip.is_loopback:
        _ssrf_block(hostname, ip_str, "loopback")
    if ip.is_link_local:
        # 169.254.x.x — blocks AWS metadata service (169.254.169.254)
        _ssrf_block(hostname, ip_str, "link-local")
    if ip.is_multicast:
        _ssrf_block(hostname, ip_str, "multicast")
    if ip.is_unspecified:
        _ssrf_block(hostname, ip_str, "unspecified")
    if ip.is_private:
        _ssrf_block(hostname, ip_str, "private RFC-1918")
    # Block reserved ranges that are not private/loopback/link-local
    # but are still non-routable (e.g. 0.0.0.0/8, 240.0.0.0/4).
    if ip.version == 4 and ip.is_reserved and not ip.is_private and not ip.is_loopback:
        _ssrf_block(hostname, ip_str, "reserved")


def ssrf_guard_or_raise(hostname: str) -> None:
    """
    Resolve hostname and block private / reserved IP ranges (SSRF prevention).

    Blocks:
      - Loopback      (127.x.x.x, ::1)
      - RFC-1918      (10.x, 172.16-31.x, 192.168.x)
      - Link-local    (169.254.x.x — AWS metadata, etc.)
      - Multicast / unspecified / reserved
      - Decimal/hex loopback bypasses (e.g., 2130706433, 0x7f000001)

    Allows:
      - All legitimate public internet IPs, including CDN providers
        like Vercel (76.76.21.x), Cloudflare (104.x), AWS CloudFront, etc.

    Raises ValueError if the target resolves to a blocked address.
    """
    # Try parsing direct IP representations (to catch bypasses like 2130706433)
    direct_ip = parse_raw_ip(hostname)
    if direct_ip:
        _check_ip_properties(direct_ip, hostname, str(direct_ip))
        return

    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve hostname: {exc}") from exc

    if not infos:
        raise ValueError("Hostname did not resolve to any address.")

    for info in infos:
        ip_str = info[4][0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise ValueError("Resolved to an invalid IP address.") from exc

        _check_ip_properties(ip, hostname, ip_str)


def _ssrf_block(hostname: str, ip_str: str, reason: str) -> None:
    """Log and raise a consistent SSRF block error."""
    log.warning("SSRF guard blocked %s: %s → %s (%s)", reason, hostname, ip_str, reason)
    raise ValueError(
        f"Target resolves to a {reason} IP address ({ip_str}). "
        "Only public internet targets are allowed."
    )


def validate_username(username: str) -> str:
    """Validate and return a cleaned username, or raise ValueError."""
    if not username or not username.strip():
        raise ValueError("Username is required.")
    u = username.strip()
    if not USERNAME_RE.match(u):
        raise ValueError(
            "Username must be 3–32 characters: letters, numbers, _ or -."
        )
    return u


def validate_email(email: str) -> str:
    """Validate and return a lowercase email, or raise ValueError."""
    if not email or not email.strip():
        raise ValueError("Email is required.")
    e = email.strip().lower()
    if not EMAIL_RE.match(e):
        raise ValueError("Invalid email address.")
    if len(e) > 254:
        raise ValueError("Email address is too long.")
    return e


def validate_password(password: str, confirm: str | None = None) -> str:
    """Validate password strength and optional confirmation match."""
    if not password:
        raise ValueError("Password is required.")
    if len(password) < PASSWORD_MIN_LEN:
        raise ValueError(f"Password must be at least {PASSWORD_MIN_LEN} characters.")
    if len(password) > 128:
        raise ValueError("Password is too long (max 128 characters).")
    if confirm is not None and password != confirm:
        raise ValueError("Passwords do not match.")
    return password


def sanitize_str(value: str, max_len: int = 500) -> str:
    """Strip whitespace and truncate a string to max_len."""
    return str(value or "").strip()[:max_len]


def extract_root_domain(domain: str) -> str:
    """
    Extract the root domain (e.g. sub.example.com -> example.com)
    supporting multi-part TLDs (e.g. example.co.uk -> example.co.uk).
    """
    if not domain:
        return ""
    
    # Strip port if present
    domain = domain.split(":")[0].strip().lower()
    
    # Skip if it is an IP address
    import ipaddress
    try:
        ipaddress.ip_address(domain)
        return domain
    except ValueError:
        pass

    parts = domain.split(".")
    if len(parts) < 3:
        return domain

    # Common multi-part TLD suffixes
    multi_part_suffixes = {
        "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "nhs.uk", "gov.uk", "ac.uk",
        "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "nic.in", "ac.in", "edu.in", "res.in", "gov.in",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
        "co.nz", "net.nz", "org.nz", "ac.nz", "govt.nz",
        "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ad.jp",
        "co.za", "net.za", "org.za", "web.za", "gov.za",
        "com.br", "net.br", "org.br", "gov.br", "edu.br",
        "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
        "com.my", "net.my", "org.my", "edu.my", "gov.my"
    }

    tld2 = f"{parts[-2]}.{parts[-1]}"
    if tld2 in multi_part_suffixes:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

