"""
DNS Configuration Scanner.
Queries MX and TXT (SPF, DMARC) records using Cloudflare's DoH JSON API.
"""

import logging
import requests

log = logging.getLogger(__name__)

CLOUDFLARE_DOH_URL = "https://cloudflare-dns.com/dns-query"
HEADERS = {"Accept": "application/dns-json"}


def _query_doh(name: str, record_type: str) -> list[str]:
    """Helper to query Cloudflare DNS-over-HTTPS JSON API."""
    try:
        resp = requests.get(
            CLOUDFLARE_DOH_URL,
            params={"name": name, "type": record_type},
            headers=HEADERS,
            timeout=4.0
        )
        if resp.status_code == 200:
            data = resp.json()
            answers = data.get("Answer", [])
            # Extract data payloads
            records = []
            for ans in answers:
                if ans.get("type") in (15, 16):  # MX (15) or TXT (16)
                    val = ans.get("data", "")
                    # Strip wrapping quotes from TXT records
                    if record_type == "TXT" and val.startswith('"') and val.endswith('"'):
                        val = val[1:-1]
                    records.append(val)
            return records
    except Exception as exc:
        log.warning("DoH lookup failed for %s (%s): %s", name, record_type, exc)
    return []


def check_dns(domain: str) -> dict:
    """
    Query MX, SPF, and DMARC DNS records for the domain.
    
    Returns
    -------
    Dict containing DNS records and configuration state:
        {
            "ok": True,
            "mx": ["10 mail.example.com"],
            "spf": "v=spf1 include:_spf.google.com ~all",
            "dmarc": "v=DMARC1; p=reject;",
            "has_mx": True,
            "has_spf": True,
            "has_dmarc": True
        }
    """
    out = {
        "ok": False,
        "mx": [],
        "spf": None,
        "dmarc": None,
        "has_mx": False,
        "has_spf": False,
        "has_dmarc": False
    }

    # If the domain is actually a raw IP address, skip DNS checks
    try:
        import ipaddress
        ipaddress.ip_address(domain)
        return out
    except ValueError:
        pass

    try:
        # Determine root domain in case of deep subdomains
        from ..utils.validators import extract_root_domain
        root_domain = extract_root_domain(domain)


        # 1. Query MX records
        mx_records = _query_doh(domain, "MX")
        if not mx_records and root_domain != domain:
            mx_records = _query_doh(root_domain, "MX")
        out["mx"] = mx_records
        out["has_mx"] = len(mx_records) > 0

        # 2. Query SPF records (TXT records containing 'v=spf1')
        txt_records = _query_doh(domain, "TXT")
        spf_rec = next((r for r in txt_records if "v=spf1" in r), None)
        if not spf_rec and root_domain != domain:
            parent_txt = _query_doh(root_domain, "TXT")
            spf_rec = next((r for r in parent_txt if "v=spf1" in r), None)
        
        out["spf"] = spf_rec
        out["has_spf"] = spf_rec is not None

        # 3. Query DMARC records (TXT records at _dmarc.<domain>)
        dmarc_domain = f"_dmarc.{domain}"
        dmarc_txt = _query_doh(dmarc_domain, "TXT")
        dmarc_rec = next((r for r in dmarc_txt if "V=DMARC1" in r.upper() or r.startswith("v=DMARC1")), None)

        if not dmarc_rec and root_domain != domain:
            parent_dmarc_domain = f"_dmarc.{root_domain}"
            parent_dmarc_txt = _query_doh(parent_dmarc_domain, "TXT")
            dmarc_rec = next((r for r in parent_dmarc_txt if "V=DMARC1" in r.upper() or r.startswith("v=DMARC1")), None)

        out["dmarc"] = dmarc_rec
        out["has_dmarc"] = dmarc_rec is not None
        out["ok"] = True

    except Exception as exc:
        log.warning("DNS scanner failed for %s: %s", domain, exc)

    return out
