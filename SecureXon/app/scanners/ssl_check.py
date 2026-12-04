"""
SSL/TLS Configuration Scanner.
Checks SSL certificate validation, days left, issuer, protocol version, and weak ciphers/protocols.
"""

import socket
import ssl
import logging
from datetime import datetime

log = logging.getLogger(__name__)

# List of cipher substrings considered weak
WEAK_CIPHER_SUBSTRINGS = [
    "RC4", "3DES", "DES", "MD5", "EXPORT", "NULL", "CBC", "ANON", "PSK"
]


def check_ssl(hostname: str, timeout: float = 4.0) -> dict:
    """
    Establish an SSL connection to the target on port 443 to parse its certificate
    and evaluate SSL/TLS configuration strength (weak protocols and ciphers).

    Returns
    -------
    Dict containing SSL status:
        {
            "ok": True,
            "version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "subject_cn": "example.com",
            "issuer_o": "DigiCert Inc",
            "not_after": "2026-10-23T12:00:00Z",
            "days_left": 120,
            "expired": False,
            "weak_protocols": ["TLSv1.0"],  # list of supported weak protocols detected
            "weak_ciphers": ["ECDHE-RSA-DES-CBC3-SHA"]     # list of negotiated/detected weak ciphers
        }
    """
    out = {
        "ok": False,
        "version": None,
        "cipher": None,
        "subject_cn": None,
        "issuer_o": None,
        "not_after": None,
        "days_left": None,
        "expired": None,
        "weak_protocols": [],
        "weak_ciphers": [],
        "error": None
    }

    # 1. Probe for certificate and negotiated settings (Verify Enabled)
    cert = None
    try:
        log.debug("Probing SSL cert for hostname=%s with validation", hostname)
        verify_context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=timeout) as vsock:
            with verify_context.wrap_socket(vsock, server_hostname=hostname) as vssock:
                cert = vssock.getpeercert()
                out["version"] = vssock.version()
                cipher_info = vssock.cipher()
                out["cipher"] = cipher_info[0] if cipher_info else "Unknown"
    except ssl.SSLError as ssle:
        # Verification failed (e.g. self-signed or expired or hostname mismatch)
        log.debug("SSL validation failed for %s, retrying without verify to parse cert", hostname)
        out["error"] = f"SSL Certification Verification Failed: {ssle.reason if hasattr(ssle, 'reason') else str(ssle)}"
        out["expired"] = True # assume expired or untrusted
        
        # Try to fetch cert without verification
        no_verify_context = ssl.create_default_context()
        no_verify_context.check_hostname = False
        no_verify_context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((hostname, 443), timeout=timeout) as nvsock:
                with no_verify_context.wrap_socket(nvsock, server_hostname=hostname) as nvssock:
                    # In python, getpeercert() is empty for CERT_NONE, but version/cipher can be read
                    out["version"] = nvssock.version()
                    cipher_info = nvssock.cipher()
                    out["cipher"] = cipher_info[0] if cipher_info else "Unknown"
        except Exception:
            pass
    except Exception as exc:
        log.warning("SSL connection failed for %s: %s", hostname, exc)
        out["error"] = str(exc)
        return out

    # 2. Extract cert info if we got it
    if cert:
        subject = dict(x[0] for x in cert.get('subject', ()))
        issuer = dict(x[0] for x in cert.get('issuer', ()))

        out["subject_cn"] = subject.get('commonName')
        out["issuer_o"] = issuer.get('organizationName') or issuer.get('commonName')

        not_after_str = cert.get('notAfter')
        if not_after_str:
            try:
                not_after = datetime.strptime(not_after_str, '%b %d %H:%M:%S %Y %Z')
                days_left = (not_after - datetime.utcnow()).days
                out["not_after"] = not_after.isoformat() + "Z"
                out["days_left"] = days_left
                out["expired"] = days_left < 0
            except Exception as pe:
                log.warning("Failed to parse cert notAfter date: %s", pe)

        out["ok"] = True

    # 3. Analyze negotiated cipher and protocol for weaknesses
    negotiated_ver = out["version"]
    negotiated_cipher = out["cipher"]

    if negotiated_ver in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
        out["weak_protocols"].append(negotiated_ver)

    if negotiated_cipher:
        # Check if negotiated cipher contains weak components or has low key strength
        is_weak_cipher = False
        for weak_sub in WEAK_CIPHER_SUBSTRINGS:
            if weak_sub in negotiated_cipher.upper():
                is_weak_cipher = True
                break
        if is_weak_cipher:
            out["weak_ciphers"].append(negotiated_cipher)

    # 4. Proactive test: Check if the server supports legacy/weak protocols (TLSv1.0 or TLSv1.1)
    # Note: Modern client configurations might fail compilation, so we check safely.
    for proto_name, proto_const in [("TLSv1.0", getattr(ssl, "PROTOCOL_TLSv1", None)),
                                    ("TLSv1.1", getattr(ssl, "PROTOCOL_TLSv1_1", None))]:
        if proto_const is not None:
            try:
                legacy_ctx = ssl.SSLContext(proto_const)
                legacy_ctx.check_hostname = False
                legacy_ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((hostname, 443), timeout=2.0) as lsock:
                    with legacy_ctx.wrap_socket(lsock, server_hostname=hostname) as lssock:
                        ver = lssock.version()
                        if ver and ver not in out["weak_protocols"]:
                            out["weak_protocols"].append(ver)
            except Exception:
                # Handshake failure or connection reset means it was rejected, which is good
                pass

    return out
