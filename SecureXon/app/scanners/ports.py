"""
Port scanner — threaded TCP connect scan.
Uses concurrent.futures for high-speed parallel probing.
"""

import socket
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

log = logging.getLogger(__name__)


def _resolve_socket_family(hostname: str) -> int:
    """
    Resolve the socket address family for a hostname.
    Returns socket.AF_INET6 if the primary resolved address is IPv6,
    otherwise returns socket.AF_INET.
    """
    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            family = info[0]
            if family in (socket.AF_INET, socket.AF_INET6):
                return family
    except socket.gaierror:
        pass
    return socket.AF_INET


def _grab_banner(s: socket.socket, port: int) -> str | None:
    """
    Attempt to read a welcome banner from the socket for specific ports.
    Supports SSH (22), FTP (21), SMTP (25), POP3 (110), IMAP (143), and MySQL (3306).
    """
    try:
        if port in (21, 22, 25, 110, 143):
            s.settimeout(1.5)
            banner = s.recv(512).decode("utf-8", errors="ignore").strip()
            if banner:
                return banner
        elif port == 3306:
            s.settimeout(1.5)
            data = s.recv(512)
            if len(data) > 5:
                proto_version = data[4]
                version_bytes = data[5:].split(b"\x00")[0]
                version_str = version_bytes.decode("utf-8", errors="ignore").strip()
                if version_str:
                    return f"MySQL {version_str} (Protocol {proto_version})"
    except Exception:
        pass
    return None


def _check_port(hostname: str, port: int, timeout: float, family: int | None = None) -> tuple[str, str | None]:
    """
    Attempt a TCP connection to (hostname, port).

    Returns
    -------
    (state, banner)
    state: "open" | "closed" | "filtered"
    banner: Banner string or None
    """
    af = family if family is not None else socket.AF_INET
    s = socket.socket(af, socket.SOCK_STREAM)
    s.settimeout(timeout)
    banner = None
    try:
        code = s.connect_ex((hostname, port))
        if code == 0:
            state = "open"
            banner = _grab_banner(s, port)
        else:
            state = "closed"
        return state, banner
    except socket.timeout:
        return "filtered", None
    except OSError:
        return "filtered", None
    finally:
        try:
            s.close()
        except OSError:
            pass


def scan_common_ports(
    hostname: str,
    ports: dict,
    timeout: float = 1.5,
    workers: int = 100,
) -> list[dict]:
    """
    Scan a dict of {port: service_name} concurrently.

    Parameters
    ----------
    hostname : str       Target hostname or IP.
    ports    : dict      Mapping of port number → service name.
    timeout  : float     Per-connection timeout in seconds.
    workers  : int       Maximum concurrent threads.

    Returns
    -------
    List of dicts sorted by port number:
        [{"port": 80, "service": "HTTP", "state": "open", "banner": None}, ...]
    """
    results: list[dict] = []
    log.info("Port scan started: target=%s ports=%d workers=%d", hostname, len(ports), workers)

    # Resolve the socket family once for the target — supports IPv4 and IPv6 targets
    family = _resolve_socket_family(hostname)
    log.debug("Port scan using socket family %s for %s", family, hostname)

    with ThreadPoolExecutor(max_workers=min(workers, len(ports))) as executor:
        future_map = {
            executor.submit(_check_port, hostname, port, timeout, family): (port, svc)
            for port, svc in ports.items()
        }
        for future in as_completed(future_map):
            port, svc = future_map[future]
            try:
                state, banner = future.result()
            except Exception as exc:
                log.warning("Port %d check raised: %s", port, exc)
                state, banner = "filtered", None
            results.append({"port": port, "service": svc, "state": state, "banner": banner})

    results.sort(key=lambda x: x["port"])
    open_count = sum(1 for r in results if r["state"] == "open")
    log.info("Port scan complete: target=%s open=%d/%d", hostname, open_count, len(results))
    return results
