"""
CORS Misconfiguration Scanner.
Detects dangerous Cross-Origin Resource Sharing configurations.
"""

import logging
import requests

log = logging.getLogger(__name__)

# Crafted evil origin to probe CORS policy
_EVIL_ORIGIN = "https://evil-attacker.com"


def check_cors(url: str, timeout: float = 6.0) -> dict:
    """
    Send a request with a crafted 'Origin' header and inspect
    the server's CORS response headers for misconfigurations.

    Returns
    -------
    dict with keys:
        enabled           : bool
        ok                : bool
        misconfigured     : bool
        allow_origin      : str | None
        allow_credentials : bool
        severity          : str  (none / low / high / critical)
        issues            : list[str]
        error             : str | None
    """
    out = {
        "enabled": True,
        "ok": False,
        "misconfigured": False,
        "allow_origin": None,
        "allow_credentials": False,
        "severity": "none",
        "issues": [],
        "error": None,
    }

    try:
        resp = requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
            verify=False,
            headers={
                "User-Agent": "SecureXon-Scanner/2.0",
                "Origin": _EVIL_ORIGIN,
            },
        )

        headers = {k.lower(): v for k, v in resp.headers.items()}
        allow_origin      = headers.get("access-control-allow-origin")
        allow_credentials = headers.get("access-control-allow-credentials", "").lower() == "true"

        out["allow_origin"]      = allow_origin
        out["allow_credentials"] = allow_credentials
        out["ok"]                = True

        issues   = []
        severity = "none"

        if allow_origin == "*":
            if allow_credentials:
                # Browsers block this combination but it still indicates bad config
                severity = "critical"
                issues.append(
                    "CRITICAL: Access-Control-Allow-Origin: * combined with "
                    "Allow-Credentials: true — attacker can make credentialed cross-origin requests"
                )
            else:
                severity = "low"
                issues.append(
                    "Wildcard CORS (*) allows any origin to read responses — "
                    "acceptable for public APIs but risky for authenticated endpoints"
                )
            out["misconfigured"] = True

        elif allow_origin and _EVIL_ORIGIN in allow_origin:
            severity = "high"
            issues.append(
                f"Server reflects arbitrary Origin header ({_EVIL_ORIGIN}) — "
                "allows any attacker domain to read cross-origin responses"
            )
            out["misconfigured"] = True
            if allow_credentials:
                severity = "critical"
                issues.append(
                    "Credentials allowed with reflected origin — "
                    "attacker can steal authenticated session data cross-origin"
                )

        out["severity"] = severity
        out["issues"]   = issues

    except requests.exceptions.SSLError:
        out["error"] = "SSL verification failed — skipping CORS check."
    except Exception as exc:
        log.warning("CORS check failed for %s: %s", url, exc)
        out["error"] = str(exc)

    return out
