"""
Whois scanner — fetches domain registration metadata.
Returns registrar, creation date, expiry, nameservers.
"""

import logging
import ipaddress
from datetime import datetime

log = logging.getLogger(__name__)


def check_whois(domain: str) -> dict:
    """
    Perform a Whois lookup for the given domain.

    Returns
    -------
    dict with keys:
        enabled, ok, registrar, created, expires, updated,
        nameservers, status, days_until_expiry, error
    """
    out = {
        "enabled": True,
        "ok": False,
        "registrar": None,
        "created": None,
        "expires": None,
        "updated": None,
        "nameservers": [],
        "status": [],
        "days_until_expiry": None,
        "error": None,
    }

    # Skip Whois for raw IP addresses
    try:
        ipaddress.ip_address(domain)
        out["enabled"] = False
        return out
    except ValueError:
        pass

    try:
        import whois  # python-whois
        w = whois.whois(domain)

        def _str(val):
            if val is None:
                return None
            if isinstance(val, list):
                val = val[0]
            if isinstance(val, datetime):
                return val.strftime("%Y-%m-%d")
            return str(val)

        out["registrar"] = _str(w.registrar)
        out["created"]   = _str(w.creation_date)
        out["expires"]   = _str(w.expiration_date)
        out["updated"]   = _str(w.updated_date)

        # Normalise nameservers to a clean list
        ns = w.name_servers or []
        if isinstance(ns, str):
            ns = [ns]
        out["nameservers"] = sorted(set(s.lower() for s in ns))

        # Status
        st = w.status or []
        if isinstance(st, str):
            st = [st]
        out["status"] = st[:4]  # cap at 4

        # Days until expiry
        exp_raw = w.expiration_date
        if isinstance(exp_raw, list):
            exp_raw = exp_raw[0]
        if isinstance(exp_raw, datetime):
            delta = exp_raw - datetime.utcnow()
            out["days_until_expiry"] = delta.days

        out["ok"] = True

    except ImportError:
        out["error"] = "python-whois not installed (run: pip install python-whois)"
        log.warning("python-whois not available")
    except Exception as exc:
        out["error"] = str(exc)
        log.warning("Whois lookup failed for %s: %s", domain, exc)

    return out
