import re
import urllib.parse

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure", "update", "account",
    "confirm", "banking", "paypal", "ebay", "amazon", "apple",
    "microsoft", "google", "password", "credential"
]

TYPOSQUAT_PATTERNS = [
    r"paypa[l1]", r"g[o0]{2}gle", r"micros[o0]ft", r"app[l1]e",
    r"arnazon", r"faceb[o0]{2}k", r"tw[i1]tter"
]

def analyze_url(url: str) -> dict:
    score = 0.0
    flags = []

    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return {"score": 1.0, "flags": ["invalid_url"]}

    # 1. Protocol check
    if parsed.scheme == "http":
        score += 0.15
        flags.append("insecure_protocol_http")

    # 2. IP address as host
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", parsed.netloc):
        score += 0.3
        flags.append("ip_address_as_host")

    # 3. URL length
    if len(url) > 75:
        score += 0.1
        flags.append("long_url")
    if len(url) > 100:
        score += 0.1
        flags.append("very_long_url")

    # 4. Too many subdomains
    subdomain_parts = parsed.netloc.split(".")
    if len(subdomain_parts) > 4:
        score += 0.15
        flags.append("excessive_subdomains")

    # 5. Suspicious keywords in URL
    url_lower = url.lower()
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in url_lower:
            score += 0.05
            flags.append(f"suspicious_keyword:{kw}")
            break

    # 6. Typosquatting patterns
    for pattern in TYPOSQUAT_PATTERNS:
        if re.search(pattern, url_lower):
            score += 0.35
            flags.append("typosquatting_detected")
            break

    # 7. Hyphens in domain
    if parsed.netloc.count("-") > 2:
        score += 0.1
        flags.append("multiple_hyphens_in_domain")

    # 8. @ symbol in URL
    if "@" in url:
        score += 0.2
        flags.append("at_symbol_in_url")

    # 9. Double slash redirect
    if "//" in parsed.path:
        score += 0.1
        flags.append("double_slash_redirect")

    # 10. Encoded characters (obfuscation)
    if "%" in url:
        score += 0.1
        flags.append("encoded_characters")

    score = min(score, 1.0)

    return {
        "score": round(score, 2),
        "flags": flags,
        "features": {
            "url_length":   len(url),
            "scheme":       parsed.scheme,
            "domain":       parsed.netloc,
            "num_subdomains": len(subdomain_parts),
            "has_at_symbol": "@" in url,
        }
    }