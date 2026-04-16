import requests
from bs4 import BeautifulSoup

PHISH_FORM_ATTRS  = ["password", "passwd", "pass", "pwd", "credential"]
PHISH_PAGE_WORDS  = ["verify your account", "confirm your identity",
                     "enter your details", "suspended", "unusual activity"]

def analyze_content(url: str) -> dict:
    score = 0.0
    flags = []
    features = {}

    try:
        resp = requests.get(url, timeout=6, allow_redirects=True,
                            headers={"User-Agent": "Mozilla/5.0 (PhishGuard/1.0)"})
        html = resp.text
        soup = BeautifulSoup(html, "html.parser")
    except requests.exceptions.SSLError:
        score += 0.2
        flags.append("ssl_error")
        return {"score": round(score, 2), "flags": flags, "features": features}
    except Exception as e:
        flags.append(f"fetch_error:{type(e).__name__}")
        return {"score": 0.1, "flags": flags, "features": features}

    # 1. Password input fields
    pw_inputs = soup.find_all("input", {"type": "password"})
    features["password_inputs"] = len(pw_inputs)
    if pw_inputs:
        score += 0.2
        flags.append("password_input_present")

    # 2. Suspicious form field names
    all_inputs = soup.find_all("input")
    for inp in all_inputs:
        name = (inp.get("name") or "").lower()
        for attr in PHISH_FORM_ATTRS:
            if attr in name:
                score += 0.1
                flags.append(f"suspicious_input_field:{name}")
                break

    # 3. External form action (data exfiltration)
    forms = soup.find_all("form")
    features["num_forms"] = len(forms)
    for form in forms:
        action = form.get("action", "")
        if action.startswith("http") and url.split("/")[2] not in action:
            score += 0.25
            flags.append("form_submits_to_external_domain")
            break

    # 4. Phishing language on page
    page_text = soup.get_text().lower()
    for phrase in PHISH_PAGE_WORDS:
        if phrase in page_text:
            score += 0.1
            flags.append(f"phish_phrase:{phrase}")

    # 5. Too many hidden fields
    hidden = soup.find_all("input", {"type": "hidden"})
    features["hidden_inputs"] = len(hidden)
    if len(hidden) > 5:
        score += 0.1
        flags.append("excessive_hidden_fields")

    # 6. Favicon from external domain
    favicon = soup.find("link", rel=lambda r: r and "icon" in r)
    if favicon and favicon.get("href", "").startswith("http"):
        score += 0.05
        flags.append("external_favicon")

    # 7. Disabled right-click (JS obfuscation signal)
    if "contextmenu" in html.lower() or "event.button==2" in html.lower():
        score += 0.1
        flags.append("right_click_disabled")

    score = min(score, 1.0)

    return {
        "score":    round(score, 2),
        "flags":    flags,
        "features": features
    }