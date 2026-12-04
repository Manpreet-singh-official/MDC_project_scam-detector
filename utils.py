"""Text cleanup and transparent rule-based analysis helpers."""
import ipaddress
import re
from urllib.parse import urlparse


def clean_text(text):
    return re.sub(r"\s+", " ", str(text)).strip()


def analyze_urgency(text):
    phrases = ["act now", "immediately", "urgent", "limited time", "account blocked",
               "account suspended", "verify now", "claim now", "within 24 hours",
               "click now", "final warning"]
    lowered = text.lower()
    found = [phrase for phrase in phrases if phrase in lowered]
    score = min(100, len(found) * 20)
    level = "High" if score >= 60 else "Medium" if score >= 20 else "Low"
    return {"score": score, "level": level, "matched_phrases": found, "reasons": found}


def analyze_url(url):
    raw = url.strip()
    candidate = raw if "://" in raw else "https://" + raw
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"error": "Enter a valid HTTP or HTTPS URL, such as https://example.com"}
    try:
        host = parsed.hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return {"error": "The URL contains an invalid domain name."}
    reasons = []
    if parsed.scheme != "https":
        reasons.append("URL does not use HTTPS")
    if len(raw) > 100:
        reasons.append("Unusually long URL")
    if "@" in parsed.netloc:
        reasons.append("Contains @ in URL authority")
    try:
        ipaddress.ip_address(host)
        reasons.append("Uses an IP address instead of a domain")
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("Contains punycode domain text")
    words = ["login", "verify", "account", "update", "secure", "wallet", "claim", "prize"]
    matches = [word for word in words if word in raw.lower()]
    if matches:
        reasons.append("Contains attention-grabbing words: " + ", ".join(matches))
    if len(host.split(".")) >= 5:
        reasons.append("Contains many subdomains")
    score = min(100, len(reasons) * 20)
    level = "High" if score >= 60 else "Medium" if score >= 20 else "Low"
    return {"score": score, "level": level, "reasons": reasons,
            "note": "Heuristic indicators only; this is not a live reputation or malware check."}
