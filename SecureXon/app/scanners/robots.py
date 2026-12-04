"""
Robots.txt Scanner and Parser.
Fetches and parses target robots.txt file to identify disallowed routes and sitemaps.
"""

import logging
from urllib.parse import urlparse
import requests

log = logging.getLogger(__name__)

_USER_AGENT = "SecuritryScanner/2.0 (Educational; Authorized Use Only)"


def check_robots(base_url: str, timeout: tuple = (3, 6)) -> dict:
    """
    Fetch and parse target robots.txt file.
    
    Returns
    -------
    Dict containing robots.txt status:
        {
            "ok": True,
            "present": True,
            "sitemaps": ["https://example.com/sitemap.xml"],
            "disallowed": ["/admin", "/backup"],
            "raw_length": 450
        }
    """
    out = {
        "ok": False,
        "present": False,
        "sitemaps": [],
        "disallowed": [],
        "raw_length": 0,
        "error": None
    }

    try:
        parsed = urlparse(base_url)
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
        log.debug("Fetching robots.txt from %s", robots_url)

        resp = requests.get(
            robots_url,
            headers={"User-Agent": _USER_AGENT},
            timeout=timeout
        )

        if resp.status_code == 200:
            out["present"] = True
            out["raw_length"] = len(resp.text)
            
            # Simple text parser
            for line in resp.text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue

                if ":" in line:
                    key, val = [x.strip() for x in line.split(":", 1)]
                    key_lower = key.lower()
                    
                    if key_lower == "disallow" and val:
                        out["disallowed"].append(val)
                    elif key_lower == "sitemap" and val:
                        out["sitemaps"].append(val)

            # Limit size of returned items
            out["disallowed"] = sorted(list(set(out["disallowed"])))[:50]
            out["sitemaps"] = sorted(list(set(out["sitemaps"])))[:10]
            out["ok"] = True
        elif resp.status_code == 404:
            out["ok"] = True  # Clean 404 means it's not present (valid security state)
            out["present"] = False
        else:
            out["error"] = f"HTTP {resp.status_code}"

    except Exception as exc:
        log.warning("Robots.txt scanner failed for %s: %s", base_url, exc)
        out["error"] = str(exc)

    return out
