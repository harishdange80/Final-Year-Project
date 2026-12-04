"""
Subdomain enumerator — wordlist-based DNS brute-force.
"""

import os
import socket
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

log = logging.getLogger(__name__)

_WORDLIST_PATH = os.path.join(
    os.path.abspath(os.path.dirname(__file__)), "..", "..", "wordlists", "subdomains.txt"
)
_FALLBACK_WORDS = ["www", "api", "dev", "staging", "admin", "mail", "smtp", "vpn", "remote"]


def _load_wordlist(limit: int = 300) -> list[str]:
    """Load subdomain wordlist from disk, fall back to a short default list."""
    try:
        with open(_WORDLIST_PATH, "r", encoding="utf-8") as fh:
            words = [
                line.strip()
                for line in fh
                if line.strip() and not line.startswith("#")
            ]
        log.debug("Loaded %d subdomain words from wordlist", len(words))
        return words[:limit]
    except FileNotFoundError:
        log.warning("Subdomain wordlist not found at %s, using fallback", _WORDLIST_PATH)
        return _FALLBACK_WORDS


def _resolve_subdomain(candidate: str) -> dict | None:
    """Resolve a single subdomain candidate to its IP address."""
    try:
        ip = socket.gethostbyname(candidate)
        return {"subdomain": candidate, "ip": ip}
    except socket.gaierror:
        return None
    except Exception as exc:
        log.warning("Unexpected error resolving %s: %s", candidate, exc)
        return None


def find_subdomains(domain: str, max_results: int = 80, workers: int = 40) -> list[dict]:
    """
    Resolve candidate subdomains for a root domain concurrently using a wordlist.

    Parameters
    ----------
    domain      : str  Target domain (e.g. "example.com").
    max_results : int  Stop after this many confirmed hits.
    workers     : int  Number of threads for parallel lookups.

    Returns
    -------
    List of dicts: [{"subdomain": "www.example.com", "ip": "93.184.216.34"}, ...]
    """
    # Skip subdomain scanning when target is a raw IP address
    import ipaddress
    try:
        ipaddress.ip_address(domain)
        log.info("Subdomain enum skipped: target is an IP address (%s)", domain)
        return []
    except ValueError:
        pass

    # Strip to root domain (e.g. sub.example.com → example.com)
    from ..utils.validators import extract_root_domain
    root = extract_root_domain(domain)


    words  = _load_wordlist()
    found: list[dict] = []

    log.info("Subdomain enum started: domain=%s words=%d workers=%d", root, len(words), workers)

    candidates = [f"{word}.{root}" for word in words]

    with ThreadPoolExecutor(max_workers=min(workers, len(candidates))) as executor:
        future_to_cand = {
            executor.submit(_resolve_subdomain, cand): cand
            for cand in candidates
        }

        for future in as_completed(future_to_cand):
            res = future.result()
            if res:
                found.append(res)
                log.debug("Subdomain found: %s → %s", res["subdomain"], res["ip"])
                if len(found) >= max_results:
                    log.info("Subdomain enum reached max_results=%d, cancelling pending tasks", max_results)
                    for f in future_to_cand:
                        f.cancel()
                    break

    log.info("Subdomain enum complete: domain=%s found=%d", root, len(found))
    return found

