SECURITY_HEADERS = {
    "Content-Security-Policy": "Mitigates XSS by restricting content sources.",
    "X-Frame-Options": "Prevents clickjacking (iframe embedding).",
    "X-Content-Type-Options": "Prevents MIME sniffing (nosniff).",
    "Strict-Transport-Security": "Forces HTTPS (HSTS).",
    "Referrer-Policy": "Controls referrer leakage.",
    "Permissions-Policy": "Restricts powerful browser features.",
    "Cross-Origin-Opener-Policy": "Helps isolate browsing context.",
}


WAF_SIGNATURES = {
    "Cloudflare": {"headers": ["cf-ray", "cf-cache-status", "cf-connecting-ip"], "cookies": ["__cfduid"]},
    "Sucuri": {"headers": ["x-sucuri-id", "x-sucuri-cache"]},
    "Incapsula / Imperva": {"headers": ["x-iinfo", "x-cdn"], "cookies": ["visid_incap", "incap_ses"]},
    "Akamai": {"headers": ["x-akamai-transformed", "x-akamai-request-id"]},
    "AWS WAF": {"headers": ["x-amzn-waf-action", "awselb"]}
}


def detect_waf(headers: dict) -> str | None:
    """Analyze HTTP response headers and cookies to check for a WAF presence."""
    headers_lower = {k.lower(): str(v).lower() for k, v in headers.items()}
    
    server = headers_lower.get("server", "")
    if "cloudflare" in server:
        return "Cloudflare"
    if "akamai" in server:
        return "Akamai"
        
    for waf_name, sigs in WAF_SIGNATURES.items():
        for h in sigs.get("headers", []):
            if h in headers_lower:
                return waf_name
        cookie_header = headers_lower.get("set-cookie", "")
        for c in sigs.get("cookies", []):
            if c in cookie_header:
                return waf_name
    return None


def analyze_security_headers(http_info: dict):
    headers = http_info.get("response_headers") or {}
    headers_lower = {k.lower(): v for k, v in headers.items()}
    
    present, missing, details = [], [], []
    for h, why in SECURITY_HEADERS.items():
        h_lower = h.lower()
        if h_lower in headers_lower:
            present.append(h)
            details.append({
                "header": h,
                "present": True,
                "value": str(headers_lower.get(h_lower))[:200],
                "why": why
            })
        else:
            missing.append(h)
            details.append({
                "header": h,
                "present": False,
                "value": None,
                "why": why
            })
            
    waf = detect_waf(headers)
    return {"present": present, "missing": missing, "details": details, "waf_detected": waf}

