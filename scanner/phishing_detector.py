"""Basic rule-based phishing heuristics for WebShield.

This only inspects the *text* of a URL. It never contacts the site.
Heuristics are indicators, not proof: legitimate sites can trigger some of them.
"""
import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "verification", "secure",
    "account", "update", "confirm", "password", "banking", "wallet", "billing",
    "invoice", "suspend", "unlock", "recover", "authenticate", "paypal", "prize",
]
SUSPICIOUS_TLDS = (
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".zip",
    ".mov", ".work", ".country", ".kim", ".loan", ".men", ".icu",
)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc",
}
SUSPICIOUS_SYMBOLS = re.compile(r"[%!$*'(),;{}|\\^~\[\]<>]")
NUMERIC_HOST = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$", re.I)


def _is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return bool(NUMERIC_HOST.match(host))


def _ind(name, points, bad, ok):
    if points > 0:
        return {"name": name, "status": "fail" if points >= 15 else "warn",
                "points": points, "detail": bad}
    return {"name": name, "status": "pass", "points": 0, "detail": ok}


def analyze_url(url):
    """Return {'score': 0-100 (higher = riskier), 'level': Low/Medium/High, 'indicators': [...]}."""
    raw = (url or "").strip()
    parsed = urlparse(raw if "://" in raw else "http://" + raw)
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    text = (host + parsed.path + (parsed.query or "")).lower()
    ind = []

    # URL length
    n = len(raw)
    ind.append(_ind("URL length", 15 if n > 100 else 8 if n > 75 else 0,
                    f"URL is {n} characters long (long URLs can hide the real destination).",
                    f"URL length is normal ({n} characters)."))

    # HTTPS
    ind.append(_ind("HTTPS", 0 if parsed.scheme == "https" else 15,
                    "URL does not use HTTPS.", "URL uses HTTPS."))

    # IP address
    ind.append(_ind("IP address as host", 25 if host and _is_ip(host) else 0,
                    "Host is an IP address instead of a domain name.",
                    "Host is a domain name."))

    # @ symbol
    ind.append(_ind("'@' symbol", 20 if "@" in parsed.netloc else 0,
                    "Contains '@' which can disguise the real destination.",
                    "No '@' symbol in the address."))

    # Other suspicious symbols
    symbols = SUSPICIOUS_SYMBOLS.findall(raw)
    ind.append(_ind("Suspicious symbols", 12 if len(symbols) >= 4 else 6 if symbols else 0,
                    f"Contains {len(symbols)} unusual symbol(s): {' '.join(sorted(set(symbols)))}",
                    "No unusual symbols found."))

    # Hyphens in domain
    hy = host.count("-")
    ind.append(_ind("Hyphens in domain", 10 if hy >= 3 else 4 if hy == 2 else 0,
                    f"Domain contains {hy} hyphens.", "Normal number of hyphens in domain."))

    # Subdomain depth
    labels = host.split(".") if host and not _is_ip(host) else []
    ind.append(_ind("Subdomain depth", 12 if len(labels) >= 5 else 5 if len(labels) == 4 else 0,
                    f"Domain has {len(labels)} parts (many subdomains are common in phishing).",
                    "Normal subdomain depth."))

    # Punycode
    ind.append(_ind("Punycode / lookalike", 12 if "xn--" in host else 0,
                    "Domain uses punycode (xn--), which can imitate other characters.",
                    "No punycode detected."))

    # Keywords
    found = [k for k in SUSPICIOUS_KEYWORDS if k in text]
    ind.append(_ind("Suspicious keywords", min(8 * len(found), 24),
                    "Contains keyword(s): " + ", ".join(found), "No suspicious keywords found."))

    # TLD
    bad_tld = host.endswith(SUSPICIOUS_TLDS)
    ind.append(_ind("Suspicious TLD", 10 if bad_tld else 0,
                    "Top-level domain is frequently abused.", "Top-level domain looks normal."))

    # Shortener
    ind.append(_ind("URL shortener", 15 if host in SHORTENERS else 0,
                    "Shortening service hides the real destination.", "Not a known URL shortener."))

    # Port
    ind.append(_ind("Non-standard port", 8 if port not in (None, 80, 443) else 0,
                    f"Uses unusual port {port}.", "Standard port."))

    # Double slash in path
    ind.append(_ind("Double slash in path", 5 if "//" in parsed.path else 0,
                    "Path contains '//' (possible redirect trick).", "Path looks normal."))

    score = min(100, sum(i["points"] for i in ind))
    level = "Low" if score < 20 else "Medium" if score < 45 else "High"
    return {"score": score, "level": level, "indicators": ind}
