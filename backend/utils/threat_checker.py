import os
import requests
import hashlib
import base64

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
PHISHTANK_API_KEY  = os.getenv("PHISHTANK_API_KEY", "")

def check_virustotal(url: str) -> dict:
    """Check URL against VirusTotal API v3."""
    if not VIRUSTOTAL_API_KEY:
        return {"checked": False, "reason": "no_api_key"}

    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers, timeout=8
        )
        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            return {
                "checked":   True,
                "malicious": malicious,
                "suspicious": suspicious,
                "total":     sum(stats.values()),
            }
    except Exception as e:
        return {"checked": False, "reason": str(e)}

    return {"checked": False, "reason": "vt_error"}


def check_phishtank(url: str) -> dict:
    """Check URL against PhishTank database."""
    try:
        payload = {"url": url, "format": "json"}
        if PHISHTANK_API_KEY:
            payload["app_key"] = PHISHTANK_API_KEY

        resp = requests.post(
            "https://checkurl.phishtank.com/checkurl/",
            data=payload, timeout=8,
            headers={"User-Agent": "PhishGuard/1.0"}
        )
        data = resp.json()
        in_db    = data.get("results", {}).get("in_database", False)
        verified = data.get("results", {}).get("verified", False)
        return {"checked": True, "in_database": in_db, "verified_phish": verified}
    except Exception as e:
        return {"checked": False, "reason": str(e)}


def check_threat_feeds(url: str) -> dict:
    score = 0.0
    flags = []

    vt = check_virustotal(url)
    pt = check_phishtank(url)

    # VirusTotal scoring
    if vt.get("checked"):
        malicious  = vt.get("malicious", 0)
        suspicious = vt.get("suspicious", 0)
        if malicious > 3:
            score += 0.6
            flags.append(f"virustotal_malicious:{malicious}_engines")
        elif malicious > 0:
            score += 0.3
            flags.append(f"virustotal_malicious:{malicious}_engines")
        if suspicious > 0:
            score += 0.1
            flags.append("virustotal_suspicious")

    # PhishTank scoring
    if pt.get("checked") and pt.get("in_database"):
        score += 0.5
        flags.append("phishtank_in_database")
        if pt.get("verified_phish"):
            score += 0.4
            flags.append("phishtank_verified_phish")

    score = min(score, 1.0)

    return {
        "score":       round(score, 2),
        "flags":       flags,
        "virustotal":  vt,
        "phishtank":   pt,
    }