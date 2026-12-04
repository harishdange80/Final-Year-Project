"""
Shodan scanner — enriches IP information with Shodan intelligence.
Uses direct REST API calls (no external shodan library required).
Requires SHODAN_API_KEY in config. Silently skips if not configured.
"""

import logging
import ipaddress
import requests

log = logging.getLogger(__name__)

SHODAN_HOST_URL = "https://api.shodan.io/shodan/host/{ip}?key={key}"


def check_shodan(hostname: str, ip: str | None, api_key: str | None) -> dict:
    """
    Query Shodan REST API for information about the target IP.

    Parameters
    ----------
    hostname : str  Target hostname
    ip       : str  Resolved IP address (can be None)
    api_key  : str  Shodan API key from config

    Returns
    -------
    dict with keys: enabled, ok, ip, org, isp, country, city,
                    open_ports, banners, vulns, tags, error
    """
    out = {
        "enabled": False,
        "ok": False,
        "ip": ip,
        "org": None,
        "isp": None,
        "country": None,
        "city": None,
        "open_ports": [],
        "banners": [],
        "vulns": [],
        "tags": [],
        "error": None,
    }

    if not api_key:
        return out

    if not ip:
        out["enabled"] = True
        out["error"] = "No IP address resolved for target."
        return out

    # Verify ip is a valid routable IP (not private/loopback)
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            out["error"] = f"Private/loopback IP ({ip}) cannot be queried in Shodan."
            out["enabled"] = True
            return out
    except ValueError:
        out["error"] = f"Invalid IP address: {ip}"
        out["enabled"] = True
        return out

    out["enabled"] = True

    try:
        resp = requests.get(
            SHODAN_HOST_URL.format(ip=ip, key=api_key),
            timeout=10,
            headers={"User-Agent": "SecureXon-Scanner/2.0"},
        )

        if resp.status_code == 404:
            out["error"] = "IP not found in Shodan database."
            out["ok"] = True  # Not an error, just no data
            return out

        if resp.status_code == 401:
            out["error"] = "Invalid Shodan API key."
            return out

        if resp.status_code != 200:
            out["error"] = f"Shodan API returned HTTP {resp.status_code}"
            return out

        host = resp.json()

        out["ip"]      = host.get("ip_str", ip)
        out["org"]     = host.get("org")
        out["isp"]     = host.get("isp")
        out["country"] = host.get("country_name")
        out["city"]    = host.get("city")
        out["tags"]    = host.get("tags", [])
        out["open_ports"] = sorted(host.get("ports", []))

        # Extract service banners (up to 8)
        banners = []
        for item in (host.get("data") or [])[:8]:
            banner_data = item.get("data", "").strip()[:200]
            port = item.get("port")
            transport = item.get("transport", "tcp")
            svc = item.get("_shodan", {}).get("module", "")
            if banner_data:
                banners.append({
                    "port": port,
                    "transport": transport,
                    "service": svc,
                    "banner": banner_data,
                })
        out["banners"] = banners

        # Known CVEs from Shodan — handle both dict (CVE-keyed) and list formats
        vulns_raw = host.get("vulns", {})
        vuln_list = []
        if isinstance(vulns_raw, dict):
            items = list(vulns_raw.items())[:10]
        elif isinstance(vulns_raw, list):
            items = []
            for v in vulns_raw[:10]:
                if isinstance(v, str):
                    items.append((v, {}))
                elif isinstance(v, dict):
                    cve_id = v.get("cve") or v.get("id", "UNKNOWN")
                    items.append((cve_id, v))
        else:
            items = []

        for cve_id, vuln_info in items:
            cvss = vuln_info.get("cvss") if isinstance(vuln_info, dict) else None
            try:
                cvss_score = float(cvss) if cvss is not None else None
            except (TypeError, ValueError):
                cvss_score = None

            if cvss_score is None:
                color = "info"
            elif cvss_score >= 9.0:
                color = "critical"
            elif cvss_score >= 7.0:
                color = "high"
            elif cvss_score >= 4.0:
                color = "medium"
            else:
                color = "low"

            vuln_list.append({
                "id": cve_id,
                "cvss": cvss,
                "cvss_color": color,
                "summary": (vuln_info.get("summary") or "" if isinstance(vuln_info, dict) else "")[:200],
            })
        out["vulns"] = vuln_list
        out["ok"] = True

    except requests.exceptions.Timeout:
        out["error"] = "Shodan API request timed out."
        log.warning("Shodan lookup timed out for %s (%s)", hostname, ip)
    except Exception as exc:
        err_str = str(exc)
        out["error"] = err_str
        log.warning("Shodan lookup failed for %s (%s): %s", hostname, ip, exc)

    return out
