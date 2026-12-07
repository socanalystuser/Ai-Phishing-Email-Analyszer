import ipaddress
import re
from urllib.parse import urlparse

URL_RE = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"']+""")
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})\b")

# These phrases are indicators, not proof of phishing.
KEYWORD_RULES = [
    (r"\b(urgent|immediately|right away|act now)\b", "Urgency language", 12,
     "The email pressures the recipient to act quickly."),
    (r"\b(verify|confirm|validate)\b.{0,35}\b(account|password|identity|payment)\b",
     "Credential/account verification request", 20,
     "The email asks the recipient to verify account or credential information."),
    (r"\b(password|login credentials|one[- ]time passcode|security code)\b",
     "Credential-related language", 15,
     "The message mentions passwords, login credentials, or security codes."),
    (r"\b(suspended|disabled|terminated|locked|permanent access loss)\b",
     "Threat of account loss", 15,
     "The message threatens account suspension or loss of access."),
    (r"\b(prize|winner|won a reward|claim your reward|lottery)\b",
     "Unexpected reward language", 12,
     "The message uses reward or prize language that may be used to lure recipients."),
    (r"\b(gift card|wire transfer|payment overdue|bank details)\b",
     "Payment or financial request", 15,
     "The message references payment or financial information."),
    (r"\b(do not contact|keep this confidential|don't tell anyone)\b",
     "Discourages verification", 12,
     "The message discourages independent verification or contacting support."),
]

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly"
}


def extract_urls(text: str) -> list[str]:
    """Extract URL-looking strings without making any network requests."""
    found = []
    for match in URL_RE.findall(text or ""):
        cleaned = match.rstrip(".,;:!?)]}")
        if cleaned and cleaned not in found:
            found.append(cleaned)
    return found


def _url_indicators(url: str) -> list[dict]:
    indicators = []
    candidate = url if "://" in url else "http://" + url
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return indicators

    try:
        ipaddress.ip_address(host)
        indicators.append({
            "name": "URL uses an IP address", "severity": "High", "points": 25,
            "evidence": f"The URL host is an IP address ({host}), rather than a conventional domain."
        })
    except ValueError:
        pass

    if host.startswith("xn--") or ".xn--" in host:
        indicators.append({
            "name": "Punycode domain", "severity": "Medium", "points": 15,
            "evidence": f"The hostname contains an IDN punycode label ({host}); inspect for lookalike characters."
        })

    if host in SHORTENER_DOMAINS:
        indicators.append({
            "name": "URL shortener", "severity": "Medium", "points": 10,
            "evidence": f"The URL uses a shortening service ({host}), which hides the final destination."
        })

    if parsed.scheme.lower() == "http":
        indicators.append({
            "name": "Unencrypted HTTP URL", "severity": "Low", "points": 5,
            "evidence": "The URL uses HTTP rather than HTTPS. This alone does not prove phishing."
        })

    if "@" in parsed.netloc:
        indicators.append({
            "name": "URL contains an @ sign", "severity": "Medium", "points": 15,
            "evidence": "An @ sign in URL authority can make the apparent destination misleading."
        })

    if host.count(".") >= 4:
        indicators.append({
            "name": "Unusually nested hostname", "severity": "Low", "points": 8,
            "evidence": f"The hostname has many subdomain labels ({host}); review the actual registrable domain."
        })
    return indicators


def analyze_email(sender: str, subject: str, body: str) -> dict:
    sender = (sender or "").strip()
    subject = (subject or "").strip()
    body = (body or "").strip()
    combined = f"{subject}\n{body}"
    indicators = []

    def add(name, severity, points, evidence):
        indicators.append({
            "name": name, "severity": severity, "points": points, "evidence": evidence
        })

    # Basic sender syntax check. This does not authenticate the sender.
    if sender and not EMAIL_RE.search(sender):
        add("Unusual sender format", "Low", 5,
            "The sender field does not look like a standard email address. Verify the original headers.")
    elif sender:
        match = EMAIL_RE.search(sender)
        domain = match.group(1).lower() if match else ""
        if domain.endswith(".test") or domain.endswith(".invalid") or domain.endswith(".example"):
            add("Reserved demonstration domain", "Info", 0,
                f"{domain} is a reserved example domain used for testing.")

    for pattern, name, points, evidence in KEYWORD_RULES:
        if re.search(pattern, combined, flags=re.IGNORECASE | re.DOTALL):
            add(name, "High" if points >= 15 else "Medium", points, evidence)

    urls = extract_urls(combined)
    for url in urls:
        for item in _url_indicators(url):
            indicators.append(item)

    # A message with a URL plus pressure/credential indicators merits extra review.
    names = {item["name"] for item in indicators}
    if urls and names.intersection({
        "Urgency language", "Credential/account verification request",
        "Threat of account loss", "Credential-related language"
    }):
        add("Suspicious URL combined with pressure", "High", 15,
            "A URL appears alongside urgency, credential, or account-threat language.")

    raw_score = sum(item["points"] for item in indicators)
    score = min(100, raw_score)
    if score >= 60:
        level = "High"
    elif score >= 30:
        level = "Medium"
    else:
        level = "Low"

    return {
        "risk_score": score,
        "risk_level": level,
        "indicators": indicators,
        "urls": urls,
        "rule_count": len(indicators),
        "method": "Transparent heuristic rules; no URLs opened and no reputation lookup performed.",
    }
