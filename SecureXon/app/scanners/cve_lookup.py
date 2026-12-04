"""
CVE Lookup scanner — queries NVD (National Vulnerability Database) API v2
to find known CVEs for detected software technologies.
Results are cached in-memory for 1 hour to avoid hammering the free API.
"""

import os
import re
import time
import logging
import requests
import json

log = logging.getLogger(__name__)

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CACHE: dict = {}   # {keyword: (timestamp, result)}
_CACHE_TTL = 3600   # 1 hour

CPE_MAPPING = {
    "wordpress": "cpe:2.3:a:wordpress:wordpress",
    "drupal": "cpe:2.3:a:drupal:drupal",
    "joomla": "cpe:2.3:a:joomla:joomla",
    "jquery": "cpe:2.3:a:jquery:jquery",
    "react": "cpe:2.3:a:facebook:react",
    "vue.js": "cpe:2.3:a:vuejs:vue.js",
    "angular": "cpe:2.3:a:angular:angular",
    "bootstrap": "cpe:2.3:a:getbootstrap:bootstrap",
    "cloudflare": "cpe:2.3:a:cloudflare:cloudflare",
    "next.js": "cpe:2.3:a:zeit:next.js",
    "laravel": "cpe:2.3:a:laravel:laravel",
    "django": "cpe:2.3:a:djangoproject:django",
    "nginx": "cpe:2.3:a:f5:nginx",
    "apache": "cpe:2.3:a:apache:http_server",
    "iis": "cpe:2.3:a:microsoft:iis",
    "openssh": "cpe:2.3:a:openbsd:openssh",
    "vsftpd": "cpe:2.3:a:vsftpd_project:vsftpd",
    "postfix": "cpe:2.3:a:postfix:postfix",
    "mysql": "cpe:2.3:a:mysql:mysql",
    "postgresql": "cpe:2.3:a:postgresql:postgresql",
}

VERSION_REGEX = re.compile(r"\b([0-9]+\.[0-9]+(?:\.[0-9]+)?[a-zA-Z0-9\-\.]*)\b")


def keyword_to_cpe(keyword: str) -> str | None:
    """Map a search keyword containing software name and version to a standard CPE 2.3 string."""
    keyword_lower = keyword.lower()
    matched_base = None
    for name, base in CPE_MAPPING.items():
        if name in keyword_lower:
            matched_base = base
            break

    if not matched_base:
        return None

    # Extract version
    match = VERSION_REGEX.search(keyword)
    if match:
        version = match.group(1)
        return f"{matched_base}:{version}"

    return None


def extract_keywords_from_ports(ports_info: list | dict) -> list[str]:
    """Parse port banners to find software and versions."""
    keywords = []
    if not isinstance(ports_info, list):
        return keywords

    for p in ports_info:
        if p.get("state") != "open":
            continue
        banner = p.get("banner")
        service = p.get("service", "")

        if not banner:
            # If no banner is available, fallback to service name
            if service and service.upper() not in ("HTTP", "HTTPS", "HTTP-ALT", "HTTPS-ALT", "HTTP-DEV"):
                keywords.append(service)
            continue

        banner_lower = banner.lower()

        # SSH banner: "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
        if "openssh" in banner_lower:
            match = re.search(r"openssh[_-]([0-9\.]+[^ \r\n]*)", banner, re.IGNORECASE)
            if match:
                keywords.append(f"OpenSSH {match.group(1)}")
            else:
                keywords.append("OpenSSH")

        # vsFTPd banner: "220 (vsFTPd 3.0.3)"
        elif "vsftpd" in banner_lower:
            match = re.search(r"vsftpd\s+([0-9\.]+[^ \)]*)", banner, re.IGNORECASE)
            if match:
                keywords.append(f"vsFTPd {match.group(1)}")
            else:
                keywords.append("vsFTPd")

        # MySQL banner: "MySQL 5.7.29 (Protocol 10)"
        elif "mysql" in banner_lower:
            match = re.search(r"mysql\s+([0-9\.]+[^ \r\n]*)", banner, re.IGNORECASE)
            if match:
                keywords.append(f"MySQL {match.group(1)}")
            else:
                keywords.append("MySQL")

        # General SMTP/Postfix/etc.
        elif "postfix" in banner_lower:
            keywords.append("Postfix")
        elif "nginx" in banner_lower:
            match = re.search(r"nginx/([0-9\.]+[^ \r\n]*)", banner, re.IGNORECASE)
            if match:
                keywords.append(f"nginx {match.group(1)}")
            else:
                keywords.append("nginx")
        elif "apache" in banner_lower:
            match = re.search(r"apache/([0-9\.]+[^ \r\n]*)", banner, re.IGNORECASE)
            if match:
                keywords.append(f"Apache {match.group(1)}")
            else:
                keywords.append("Apache")
        else:
            # Fallback: if there is a clean version string in the banner
            version_match = VERSION_REGEX.search(banner)
            if version_match:
                keywords.append(f"{service} {version_match.group(1)}")
            else:
                if service:
                    keywords.append(service)

    return list(set(keywords))


def _cached_nvd_search(search_val: str, is_cpe: bool = False, max_results: int = 5) -> list[dict]:
    """Query NVD API with simple in-memory cache and rate-limit handling."""
    now = time.time()
    cache_key = f"{'cpe:' if is_cpe else 'kw:'}{search_val}"
    if cache_key in _CACHE:
        ts, data = _CACHE[cache_key]
        if now - ts < _CACHE_TTL:
            return data

    nvd_key = os.environ.get("NVD_API_KEY")
    headers = {"User-Agent": "Securitry-CVE-Scanner/1.0"}
    if nvd_key:
        headers["apiKey"] = nvd_key

    params = {"resultsPerPage": max_results}
    if is_cpe:
        params["cpeName"] = search_val
    else:
        params["keywordSearch"] = search_val

    retries = 3
    backoff = 2.0
    for attempt in range(retries):
        try:
            resp = requests.get(
                NVD_API_BASE,
                params=params,
                timeout=8,
                headers=headers,
            )
            if resp.status_code in (403, 429, 503):
                log.warning("NVD API rate limit or error (status %d), retrying in %.1f seconds...", resp.status_code, backoff)
                time.sleep(backoff)
                backoff *= 2
                continue
            
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities", [])
            result = []
            for v in vulns:
                cve = v.get("cve", {})
                cve_id = cve.get("id", "")
                descriptions = cve.get("descriptions", [])
                desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "No description.")

                # Extract CVSS v3 score if available
                score = None
                severity = "UNKNOWN"
                metrics = cve.get("metrics", {})
                cvss3 = metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or []
                if cvss3:
                    score = cvss3[0].get("cvssData", {}).get("baseScore")
                    severity = cvss3[0].get("cvssData", {}).get("baseSeverity", "UNKNOWN")
                else:
                    cvss2 = metrics.get("cvssMetricV2", [])
                    if cvss2:
                        score = cvss2[0].get("cvssData", {}).get("baseScore")
                        severity = cvss2[0].get("baseSeverity", "UNKNOWN")

                result.append({
                    "id": cve_id,
                    "description": desc[:300],
                    "score": score,
                    "severity": severity.upper(),
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                })
            _CACHE[cache_key] = (now, result)
            return result
        except Exception as exc:
            log.warning("NVD CVE lookup failed for '%s' (attempt %d/%d): %s", search_val, attempt + 1, retries, exc)
            if attempt == retries - 1:
                return []
            time.sleep(1.0)
    return []


def _ai_filter_cves_openrouter(raw_findings: list, tech_info: dict, ports_info: list | dict) -> list:
    """Use OpenRouter API with google/gemini-2.0-flash to filter out false positives."""
    openrouter_key = os.environ.get("OPENROUTER_API_KEY")
    if not openrouter_key:
        log.info("No OPENROUTER_API_KEY configured. Skipping AI false positive filtering.")
        return raw_findings

    # Clean ports_info for prompt context
    ports_info_cleaned = []
    if isinstance(ports_info, list):
        for p in ports_info:
            if p.get("state") == "open":
                ports_info_cleaned.append({
                    "port": p.get("port"),
                    "service": p.get("service"),
                    "banner": p.get("banner")
                })

    prompt = f"""
You are a Cyber Security SOC Analyst. Your task is to filter false positive vulnerabilities from a raw list of CVE findings based on the detected environment profile of the target website.

Environment Profile:
- Web Technologies: {json.dumps(tech_info.get('from_headers', {}))} | {json.dumps(tech_info.get('from_html', []))}
- Open Ports & Banners: {json.dumps(ports_info_cleaned)}

Raw CVE Findings:
{json.dumps(raw_findings, indent=2)}

Instructions:
1. Review the Raw CVE Findings.
2. Verify if the CVE actually applies to the detected technologies and versions in the Environment Profile.
3. Remove clear False Positives, such as:
   - CVEs for a completely different software or OS (e.g. if the target uses Linux/Nginx but a CVE is for Microsoft IIS/Windows).
   - CVEs with name collisions (e.g., matching "React" keyword but the CVE is for a React native mobile package, not the React web library).
   - CVEs for versions outside the detected version range (if version is known).
4. Return ONLY a valid JSON object matching the format below. Do not include any markdown formatting like ```json or explanation text.

Response Format:
{{
  "findings": [
    {{
      "keyword": "Technology/Service Name",
      "cves": [
        {{
          "id": "CVE-XXXX-XXXX",
          "description": "Short description...",
          "score": 7.5,
          "severity": "HIGH",
          "url": "https://..."
        }}
      ]
    }}
  ]
}}
"""

    headers = {
        "Authorization": f"Bearer {openrouter_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://securexon.app",
        "X-Title": "SecureXon"
    }

    payload = {
        "model": "google/gemini-2.0-flash",
        "messages": [
            {
                "role": "user",
                "content": prompt
            }
        ]
    }

    try:
        resp = requests.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers=headers,
            json=payload,
            timeout=25
        )
        if resp.status_code == 200:
            result_json = resp.json()
            choices = result_json.get("choices")
            if choices:
                ai_text = choices[0].get("message", {}).get("content", "").strip()
                # Remove possible markdown wrapper
                if ai_text.startswith("```json"):
                    ai_text = ai_text[7:]
                if ai_text.endswith("```"):
                    ai_text = ai_text[:-3]
                ai_text = ai_text.strip()
                
                filtered_data = json.loads(ai_text)
                if "findings" in filtered_data:
                    log.info("Successfully filtered false positive CVEs using OpenRouter.")
                    return filtered_data["findings"]
            log.warning("OpenRouter responded but payload was not parsed correctly: %s", resp.text[:300])
        else:
            log.warning("OpenRouter API error (status %d): %s", resp.status_code, resp.text[:300])
    except Exception as exc:
        log.warning("Failed to run OpenRouter AI false positive filter: %s", exc)

    return raw_findings


def local_pre_filter_cves(raw_findings: list, tech_info: dict, ports_info: list | dict) -> list:
    """
    Perform local heuristics on raw NVD findings before passing to OpenRouter:
    1. Filter out OS mismatch CVEs (e.g., Windows-only bugs if running Linux/Nginx, or vice-versa).
    2. Check version string boundaries described in text (e.g., if target version is 2.4.49, but description says 'only affects 2.2.x').
    """
    filtered = []
    
    headers_lower = {}
    if tech_info and isinstance(tech_info.get("from_headers"), dict):
        headers_lower = {k.lower(): str(v).lower() for k, v in tech_info["from_headers"].items()}
    
    server_hdr = headers_lower.get("server", "")
    powered_hdr = headers_lower.get("x-powered-by", "")
    
    is_windows = "win32" in server_hdr or "iis" in server_hdr or "microsoft" in server_hdr or "asp.net" in powered_hdr
    is_linux = "ubuntu" in server_hdr or "debian" in server_hdr or "centos" in server_hdr or "redhat" in server_hdr
    
    for finding in raw_findings:
        keyword = finding.get("keyword", "")
        cves = finding.get("cves", [])
        
        kw_version = None
        v_match = VERSION_REGEX.search(keyword)
        if v_match:
            kw_version = v_match.group(1)
            
        keep_cves = []
        for c in cves:
            desc = c.get("description", "").lower()
            
            # Heuristic 1: OS Mismatch check
            if is_windows and ("linux" in desc or "unix" in desc or "ubuntu" in desc or "debian" in desc):
                log.info("Local pre-filter skipped CVE %s: OS mismatch (target is Windows, CVE is Linux/Unix)", c["id"])
                continue
            if is_linux and ("windows" in desc or "microsoft iis" in desc or "win32" in desc or "msrpc" in desc):
                log.info("Local pre-filter skipped CVE %s: OS mismatch (target is Linux, CVE is Windows)", c["id"])
                continue
                
            # Heuristic 2: Out of range version checks (e.g. "prior to X.X", "before X.X")
            if kw_version:
                m_before = re.search(r"(?:before|prior to|earlier than|versions <)\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", desc)
                if m_before:
                    before_ver = m_before.group(1)
                    try:
                        t_parts = [int(x) for x in re.findall(r"\d+", kw_version)]
                        b_parts = [int(x) for x in re.findall(r"\d+", before_ver)]
                        length = max(len(t_parts), len(b_parts))
                        t_parts += [0] * (length - len(t_parts))
                        b_parts += [0] * (length - len(b_parts))
                        if t_parts >= b_parts:
                            log.info("Local pre-filter skipped CVE %s: Version out of range (target %s >= vulnerable limit %s)", c["id"], kw_version, before_ver)
                            continue
                    except Exception:
                        pass
                        
            keep_cves.append(c)
            
        if keep_cves:
            filtered.append({"keyword": keyword, "cves": keep_cves})
            
    return filtered


def lookup_cves(tech_info: dict, ports_info: list | dict = None) -> dict:
    """
    Given the technology detection result and open port details,
    looks up CVEs for discovered software.
    """
    out = {"enabled": True, "ok": False, "findings": [], "error": None}

    # Extract search keywords from technology fingerprinting
    keywords_to_search = []
    if tech_info and tech_info.get("enabled") is not False:
        # From header-based detection
        for header_name, val in (tech_info.get("from_headers") or {}).items():
            if val and val != "—":
                kw = val.replace("/", " ").strip()
                if kw:
                    keywords_to_search.append(kw)

        # From HTML detection
        for lib in (tech_info.get("from_html") or []):
            if lib:
                keywords_to_search.append(lib)

    # Extract search keywords from open ports and banners
    if ports_info:
        keywords_to_search.extend(extract_keywords_from_ports(ports_info))

    # De-duplicate keywords
    seen = set()
    unique_kws = []
    for kw in keywords_to_search:
        if kw.lower() not in seen:
            seen.add(kw.lower())
            unique_kws.append(kw)
            
    # Cap to max 10 searches to keep scan times reasonable
    unique_kws = unique_kws[:10]

    if not unique_kws:
        out["ok"] = True
        return out

    raw_findings = []
    for kw in unique_kws:
        cves = []
        cpe = keyword_to_cpe(kw)
        if cpe:
            log.info("Searching NVD using CPE: %s", cpe)
            cves = _cached_nvd_search(cpe, is_cpe=True, max_results=3)

        # If CPE search returned nothing or no CPE mapping exists, fallback to keyword search
        if not cves:
            log.info("Searching NVD using keyword: %s", kw)
            cves = _cached_nvd_search(kw, is_cpe=False, max_results=3)

        if cves:
            raw_findings.append({"keyword": kw, "cves": cves})
        
        # Small delay to be polite to NVD API (even with key)
        time.sleep(0.15)

    # Local Pre-Filtering to save API tokens
    pre_filtered = local_pre_filter_cves(raw_findings, tech_info, ports_info)

    # AI False Positive Filtering
    filtered_findings = _ai_filter_cves_openrouter(pre_filtered, tech_info, ports_info)
    out["findings"] = filtered_findings
    out["ok"] = True
    return out
