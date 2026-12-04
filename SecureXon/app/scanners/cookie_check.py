"""
Cookie Security Analyzer.
Checks HTTP cookies for Secure, HttpOnly, and SameSite flags.
"""

import logging
import requests

log = logging.getLogger(__name__)


def check_cookies(url: str, timeout: float = 6.0) -> dict:
    """
    Fetch the target URL and inspect all Set-Cookie headers for
    missing security flags.

    Returns
    -------
    dict with keys:
        enabled   : bool
        ok        : bool
        cookies   : list of dicts  (name, secure, http_only, samesite, issues)
        total     : int
        insecure  : int
        error     : str | None
    """
    out = {
        "enabled": True,
        "ok": False,
        "cookies": [],
        "total": 0,
        "insecure": 0,
        "error": None,
    }

    try:
        resp = requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
            verify=False,
            headers={"User-Agent": "SecureXon-Scanner/2.0"},
        )
        cookies_parsed = []
        raw_cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, "getlist") else []

        # Fallback: parse from requests cookies
        if not raw_cookies:
            for c in resp.cookies:
                entry = {
                    "name": c.name,
                    "secure": c.secure,
                    "http_only": True,   # requests jar sets httponly by default parse
                    "samesite": None,
                    "issues": [],
                }
                issues = []
                if not c.secure:
                    issues.append("Missing Secure flag — cookie transmitted over HTTP")
                entry["issues"] = issues
                cookies_parsed.append(entry)
        else:
            for raw in raw_cookies:
                parts = [p.strip() for p in raw.split(";")]
                name = parts[0].split("=")[0] if parts else "unknown"
                directives = {p.split("=")[0].strip().lower(): p.split("=", 1)[1].strip() if "=" in p else True
                              for p in parts[1:]}

                secure    = "secure" in directives
                http_only = "httponly" in directives
                samesite  = directives.get("samesite") or None

                issues = []
                if not secure:
                    issues.append("Missing Secure flag — cookie can be sent over plain HTTP")
                if not http_only:
                    issues.append("Missing HttpOnly flag — cookie accessible via JavaScript (XSS risk)")
                if not samesite:
                    issues.append("Missing SameSite attribute — vulnerable to CSRF attacks")
                elif str(samesite).lower() == "none" and not secure:
                    issues.append("SameSite=None requires Secure flag")

                cookies_parsed.append({
                    "name": name,
                    "secure": secure,
                    "http_only": http_only,
                    "samesite": samesite,
                    "issues": issues,
                })

        insecure_count = sum(1 for c in cookies_parsed if c["issues"])
        out["cookies"]  = cookies_parsed
        out["total"]    = len(cookies_parsed)
        out["insecure"] = insecure_count
        out["ok"]       = True

    except requests.exceptions.SSLError:
        out["error"] = "SSL verification failed — skipping cookie check."
    except Exception as exc:
        log.warning("Cookie check failed for %s: %s", url, exc)
        out["error"] = str(exc)

    return out
