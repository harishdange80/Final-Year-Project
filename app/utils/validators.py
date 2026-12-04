"""Validate web scan targets and block local-network destinations.

This module performs an initial DNS check. Callers must connect to one of the
returned IP addresses (while preserving the hostname for TLS and Host headers)
instead of resolving the hostname again; otherwise DNS rebinding can bypass
this check. Only scan systems you are authorized to assess.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit


@dataclass(frozen=True)
class ValidatedTarget:
    """A normalized HTTP(S) URL and the public IPs resolved during validation."""

    url: str
    hostname: str
    port: int
    addresses: tuple[str, ...]


def _normalize_hostname(hostname: str) -> str:
    """Return a lowercase ASCII hostname or normalized IP literal."""
    hostname = hostname.rstrip(".")
    try:
        return ipaddress.ip_address(hostname).compressed
    except ValueError:
        try:
            normalized = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Target hostname is invalid") from exc

        if not normalized or len(normalized) > 253:
            raise ValueError("Target hostname is invalid")

        labels = normalized.split(".")
        if any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or any(not (char.isalnum() or char == "-") for char in label)
            for label in labels
        ):
            raise ValueError("Target hostname is invalid")
        return normalized


def _resolve_public_addresses(hostname: str, port: int) -> tuple[str, ...]:
    """Resolve a host and reject it if any answer is not globally routable."""
    try:
        records = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise ValueError("Target hostname could not be resolved") from exc

    addresses = {
        ipaddress.ip_address(record[4][0].split("%", 1)[0])
        for record in records
    }
    if not addresses:
        raise ValueError("Target hostname has no usable IP addresses")

    if any(not address.is_global for address in addresses):
        raise ValueError("Target resolves to a non-public network address")

    return tuple(sorted(address.compressed for address in addresses))


def validate_target_url(raw_url: str) -> ValidatedTarget:
    """Validate an HTTP(S) target and reject SSRF-prone local destinations.

    This entry point deliberately allows only ports 80 and 443. It checks all
    DNS answers so a hostname with both public and private records is rejected.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("Target URL is required")

    candidate = raw_url.strip()
    if any(ord(char) < 32 or char.isspace() for char in candidate):
        raise ValueError("Target URL must not contain whitespace or control characters")

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Target URL is malformed") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS targets are supported")
    if not parsed.netloc or not hostname:
        raise ValueError("Target URL must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials in target URLs are not allowed")

    hostname = _normalize_hostname(hostname)
    effective_port = port or (443 if scheme == "https" else 80)
    if effective_port not in {80, 443}:
        raise ValueError("Only ports 80 and 443 are allowed")

    addresses = _resolve_public_addresses(hostname, effective_port)
    display_host = f"[{hostname}]" if ":" in hostname else hostname
    authority = display_host
    if port is not None:
        authority = f"{display_host}:{effective_port}"

    normalized_url = urlunsplit(
        (scheme, authority, parsed.path or "/", parsed.query, "")
    )
    return ValidatedTarget(
        url=normalized_url,
        hostname=hostname,
        port=effective_port,
        addresses=addresses,
    )
