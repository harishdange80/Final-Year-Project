"""
Directory brute-forcer — HTTP path discovery via wordlist.
Uses a persistent session per thread for thread-safe connection reuse.
"""

import os
import logging
import threading
from urllib.parse import urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests

log = logging.getLogger(__name__)

_WORDLIST_PATH = os.path.join(
    os.path.abspath(os.path.dirname(__file__)), "..", "..", "wordlists", "directories.txt"
)
_FALLBACK_WORDS = ["admin", "login", "robots.txt", ".git/", ".env", "sitemap.xml", "api", "backup"]
_INTERESTING_CODES = {200, 204, 301, 302, 401, 403}
_USER_AGENT = "SecuritryScanner/2.0 (Educational; Authorized Use Only)"

# Thread-local storage for requests sessions
_thread_local = threading.local()


def _get_thread_session() -> requests.Session:
    """Return the requests.Session associated with the current thread, creating one if needed."""
    if not hasattr(_thread_local, "session"):
        session = requests.Session()
        session.headers["User-Agent"] = _USER_AGENT
        _thread_local.session = session
    return _thread_local.session


def _load_wordlist(limit: int = 400) -> list[str]:
    """Load directory wordlist, fall back to a short default list."""
    try:
        with open(_WORDLIST_PATH, "r", encoding="utf-8") as fh:
            words = [
                line.strip().lstrip("/")
                for line in fh
                if line.strip() and not line.startswith("#")
            ]
        log.debug("Loaded %d directory words", len(words))
        return words[:limit]
    except FileNotFoundError:
        log.warning("Directory wordlist not found, using fallback")
        return _FALLBACK_WORDS


def _probe_directory(base_url: str, word: str, timeout: tuple) -> dict | None:
    """Probe a single directory path utilizing the thread's persistent session."""
    session = _get_thread_session()
    target = urljoin(base_url.rstrip("/") + "/", word)
    try:
        # Use HEAD first for speed — fall back to GET if method not allowed
        resp = session.head(target, timeout=timeout, allow_redirects=True)
        code = resp.status_code

        if code in (405, 403):
            resp = session.get(target, timeout=timeout, allow_redirects=True)
            code = resp.status_code

        if code in _INTERESTING_CODES:
            return {"path": "/" + word, "status": code, "final_url": resp.url}

    except requests.exceptions.Timeout:
        log.debug("Timeout probing %s", target)
    except requests.exceptions.RequestException as exc:
        log.debug("Request error for %s: %s", target, exc)
    return None


def brute_directories(
    base_url: str,
    max_results: int = 60,
    timeout: tuple = (3, 6),
    workers: int = 30,
) -> list[dict]:
    """
    Probe a URL for common directories and files concurrently.

    Parameters
    ----------
    base_url    : str    Target base URL (e.g. "https://example.com").
    max_results : int    Stop after this many interesting paths are found.
    timeout     : tuple  (connect_timeout, read_timeout) in seconds.
    workers     : int    Number of concurrent threads.

    Returns
    -------
    List of dicts with interesting paths:
        [{"path": "/admin", "status": 200, "final_url": "https://example.com/admin/"}]
    """
    words   = _load_wordlist()
    results: list[dict] = []

    log.info("Dir brute-force started: target=%s words=%d workers=%d", base_url, len(words), workers)

    with ThreadPoolExecutor(max_workers=min(workers, len(words))) as executor:
        future_to_word = {
            executor.submit(_probe_directory, base_url, word, timeout): word
            for word in words
        }

        for future in as_completed(future_to_word):
            res = future.result()
            if res:
                results.append(res)
                log.debug("Dir found: %s → %d", res["final_url"], res["status"])
                if len(results) >= max_results:
                    log.info("Dir brute-force reached max_results=%d, cancelling pending tasks", max_results)
                    for f in future_to_word:
                        f.cancel()
                    break

    log.info("Dir brute-force complete: target=%s found=%d", base_url, len(results))
    return results
