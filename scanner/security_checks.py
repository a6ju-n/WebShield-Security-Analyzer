"""Passive, non-intrusive security checks for WebShield.

Only performs normal GET requests, follows redirects manually, and opens one
TLS connection to read the certificate. No exploit or intrusive testing.
"""
import ipaddress
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests
import urllib3

from .phishing_detector import analyze_url

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

REQUEST_TIMEOUT = (5, 10)          # (connect, read) seconds
SSL_TIMEOUT = 6
MAX_REDIRECTS = 5
USER_AGENT = "WebShield/1.0 (passive security scanner; non-intrusive)"
REDIRECT_CODES = {301, 302, 303, 307, 308}
# Private/loopback targets are blocked by default. Set WEBSHIELD_ALLOW_PRIVATE=1
# to scan your own local/dev servers.
ALLOW_PRIVATE = os.environ.get("WEBSHIELD_ALLOW_PRIVATE", "1") == "1"

HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$",
    re.I,
)


class ScanError(Exception):
    """A user-facing scan problem (bad URL, unreachable site, blocked target...)."""


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- validation
def validate_url(raw):
    """Syntax-validate a URL and return it normalised (adds http:// if no scheme)."""
    raw = (raw or "").strip()
    if not raw:
        raise ScanError("Please enter a URL.")
    if len(raw) > 2048:
        raise ScanError("URL is too long (max 2048 characters).")
    if re.search(r"\s", raw):
        raise ScanError("URL must not contain spaces.")
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise ScanError("Only http:// and https:// URLs can be scanned.")
    host = parsed.hostname
    if not host:
        raise ScanError("URL has no valid hostname.")
    try:
        parsed.port
    except ValueError:
        raise ScanError("URL has an invalid port.")
    if not _is_ip(host):
        if "." not in host and host != "localhost":
            raise ScanError("Hostname looks incomplete (example: example.com).")
        if not HOST_RE.match(host):
            raise ScanError("Hostname contains invalid characters.")
    return parsed._replace(fragment="").geturl()


def check_host_allowed(host):
    """Resolve the host and refuse private/internal addresses unless allowed."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise ScanError(f"Could not resolve '{host}'. Check the domain name.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        blocked = (ip.is_private or ip.is_loopback or ip.is_link_local or
                   ip.is_reserved or ip.is_multicast or ip.is_unspecified)
        if blocked and not ALLOW_PRIVATE:
            raise ScanError(
                "Scanning private/internal addresses is disabled. To scan your own "
                "local server, start WebShield with WEBSHIELD_ALLOW_PRIVATE=1.")


# ------------------------------------------------------------------ network
def fetch_with_redirects(start_url):
    """GET the URL, following redirects manually (each hop is re-validated)."""
    session = requests.Session()
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8"}
    chain, seen = [], set()
    url, verify = start_url, True
    too_many = loop = False
    resp = None

    while True:
        check_host_allowed(urlparse(url).hostname)
        try:
            resp = session.get(url, headers=headers, timeout=REQUEST_TIMEOUT,
                               allow_redirects=False, verify=verify, stream=True)
        except requests.exceptions.SSLError:
            if verify:            # retry without verification so headers can still be read
                verify = False
                continue
            raise ScanError("SSL handshake failed.")
        except requests.exceptions.Timeout:
            raise ScanError("The request timed out.")
        except requests.exceptions.ConnectionError:
            raise ScanError("Could not connect to the website.")
        except requests.exceptions.RequestException as exc:
            raise ScanError(f"Request failed: {exc.__class__.__name__}")

        resp.close()
        chain.append({"url": url, "status": resp.status_code})
        seen.add(url)

        location = resp.headers.get("Location")
        if resp.status_code in REDIRECT_CODES and location:
            nxt = urljoin(url, location)
            if urlparse(nxt).scheme not in ("http", "https"):
                break
            if nxt in seen:
                loop = True
                break
            if len(chain) > MAX_REDIRECTS:
                too_many = True
                break
            url = nxt
            continue
        break

    return {
        "chain": chain,
        "final_url": chain[-1]["url"],
        "status_code": resp.status_code,
        "headers": {k.lower(): v for k, v in resp.headers.items()},
        "response_ms": round(resp.elapsed.total_seconds() * 1000),
        "too_many_redirects": too_many,
        "redirect_loop": loop,
    }


def check_ssl(hostname, port=443):
    """Open a TLS connection and read certificate details."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=SSL_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                version = tls.version()
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)
        days_left = (expires - datetime.now(timezone.utc)).days
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        return {"available": True, "valid": True, "protocol": version,
                "issuer": issuer.get("organizationName") or issuer.get("commonName", "Unknown"),
                "expires": expires.strftime("%Y-%m-%d"), "days_left": days_left, "error": ""}
    except ssl.SSLCertVerificationError as exc:
        return {"available": True, "valid": False, "error": exc.verify_message or "Certificate invalid"}
    except (ssl.SSLError, OSError) as exc:
        return {"available": False, "valid": False,
                "error": f"No working TLS on port {port} ({exc.__class__.__name__})"}


# ------------------------------------------------------------------- scoring
def _check(name, category, status, detail, max_points, fix=""):
    factor = {"pass": 1.0, "warn": 0.5, "fail": 0.0}[status]
    return {"name": name, "category": category, "status": status, "detail": detail,
            "points": round(max_points * factor, 1), "max_points": max_points,
            "fix": fix if status != "pass" else ""}


def _risk_level(score, phishing_level):
    risk = "Low" if score >= 80 else "Medium" if score >= 50 else "High"
    if phishing_level == "High":
        risk = "High"
    elif phishing_level == "Medium" and risk == "Low":
        risk = "Medium"
    return risk


def _strip_www(host):
    return (host or "").lower().removeprefix("www.")


def run_scan(raw_url):
    """Run all checks and return a JSON-serialisable result dict."""
    start_url = validate_url(raw_url)
    start = urlparse(start_url)
    check_host_allowed(start.hostname)

    fetch = fetch_with_redirects(start_url)
    final_url = fetch["final_url"]
    final = urlparse(final_url)
    is_https = final.scheme == "https"
    ssl_info = check_ssl(final.hostname, final.port if (is_https and final.port) else 443)
    phishing = analyze_url(final_url)
    h = fetch["headers"]
    checks = []

    # 1. HTTPS usage (20)
    checks.append(_check("HTTPS usage", "Transport",
                         "pass" if is_https else "fail",
                         "Final page is served over HTTPS." if is_https
                         else "Final page is served over plain HTTP (unencrypted).",
                         20, "Serve the whole site over HTTPS and redirect all HTTP traffic."))

    # 2. SSL availability / certificate (15)
    if not ssl_info["available"]:
        checks.append(_check("SSL/TLS certificate", "Transport", "fail", ssl_info["error"], 15,
                             "Install a valid TLS certificate (e.g. free Let's Encrypt)."))
    elif not ssl_info["valid"]:
        checks.append(_check("SSL/TLS certificate", "Transport", "fail",
                             f"Certificate failed validation: {ssl_info['error']}", 15,
                             "Replace the expired, self-signed or mismatched certificate."))
    elif ssl_info["days_left"] <= 30:
        checks.append(_check("SSL/TLS certificate", "Transport", "warn",
                             f"Valid but expires in {ssl_info['days_left']} days ({ssl_info['expires']}).", 15,
                             "Renew the certificate and enable auto-renewal."))
    else:
        checks.append(_check("SSL/TLS certificate", "Transport", "pass",
                             f"Valid certificate from {ssl_info['issuer']}, {ssl_info['protocol']}, "
                             f"expires {ssl_info['expires']} ({ssl_info['days_left']} days).", 15))

    # 3. HTTP -> HTTPS redirect (10)
    if start.scheme == "https":
        checks.append(_check("HTTP to HTTPS redirect", "Transport", "pass",
                             "Scan began on an HTTPS URL (HTTP upgrade was not tested).", 10))
    elif is_https:
        checks.append(_check("HTTP to HTTPS redirect", "Transport", "pass",
                             "HTTP request is redirected to HTTPS.", 10))
    else:
        checks.append(_check("HTTP to HTTPS redirect", "Transport", "fail",
                             "The HTTP version does not redirect to HTTPS.", 10,
                             "Add a permanent (301) redirect from HTTP to HTTPS."))

    # 4. HSTS (10)
    hsts = h.get("strict-transport-security")
    if not is_https:
        checks.append(_check("Strict-Transport-Security (HSTS)", "Headers", "fail",
                             "HSTS only works over HTTPS and the page is not on HTTPS.", 10,
                             "Enable HTTPS first, then add the HSTS header."))
    elif not hsts:
        checks.append(_check("Strict-Transport-Security (HSTS)", "Headers", "fail",
                             "Header is missing.", 10,
                             "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"))
    else:
        m = re.search(r"max-age=(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        if age >= 15552000:
            checks.append(_check("Strict-Transport-Security (HSTS)", "Headers", "pass",
                                 f"Present (max-age={age}).", 10))
        else:
            checks.append(_check("Strict-Transport-Security (HSTS)", "Headers", "warn",
                                 f"Present but max-age is short ({age}s).", 10,
                                 "Use a max-age of at least 15552000 (180 days); 1 year is common."))

    # 5. CSP (10)
    csp = h.get("content-security-policy")
    if csp:
        weak = [k for k in ("'unsafe-inline'", "'unsafe-eval'") if k in csp]
        if weak:
            checks.append(_check("Content-Security-Policy (CSP)", "Headers", "warn",
                                 "Present but allows " + ", ".join(weak) + ".", 10,
                                 "Remove unsafe directives; use nonces or hashes for inline scripts."))
        else:
            checks.append(_check("Content-Security-Policy (CSP)", "Headers", "pass", "Present.", 10))
    elif h.get("content-security-policy-report-only"):
        checks.append(_check("Content-Security-Policy (CSP)", "Headers", "warn",
                             "Only a Report-Only policy found (not enforced).", 10,
                             "Switch to an enforced Content-Security-Policy header."))
    else:
        checks.append(_check("Content-Security-Policy (CSP)", "Headers", "fail",
                             "Header is missing.", 10,
                             "Add a Content-Security-Policy restricting where scripts/styles load from."))

    # 6. X-Frame-Options (7)
    xfo = (h.get("x-frame-options") or "").strip().upper()
    if xfo in ("DENY", "SAMEORIGIN"):
        checks.append(_check("X-Frame-Options", "Headers", "pass", f"Set to {xfo}.", 7))
    elif csp and "frame-ancestors" in csp.lower():
        checks.append(_check("X-Frame-Options", "Headers", "pass",
                             "Clickjacking protection via CSP frame-ancestors.", 7))
    elif xfo:
        checks.append(_check("X-Frame-Options", "Headers", "warn", f"Unrecognised value '{xfo}'.", 7,
                             "Use DENY or SAMEORIGIN."))
    else:
        checks.append(_check("X-Frame-Options", "Headers", "fail", "Header is missing.", 7,
                             "Add X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors) to stop clickjacking."))

    # 7. X-Content-Type-Options (7)
    xcto = (h.get("x-content-type-options") or "").strip().lower()
    checks.append(_check("X-Content-Type-Options", "Headers",
                         "pass" if xcto == "nosniff" else "fail",
                         "Set to nosniff." if xcto == "nosniff" else "Header is missing or not 'nosniff'.",
                         7, "Add X-Content-Type-Options: nosniff"))

    # 8. HTTP status (6)
    code = fetch["status_code"]
    if 200 <= code < 300:
        st, d, fix = "pass", f"Responded with HTTP {code}.", ""
    elif code >= 500:
        st, d, fix = "fail", f"Server error (HTTP {code}).", "Investigate server errors on this URL."
    else:
        st, d, fix = "warn", f"Final response was HTTP {code}.", "Make sure the URL resolves to a normal 200 page."
    checks.append(_check("HTTP response status", "Response", st, d, 6, fix))

    # 9. Redirects (5)
    hops = len(fetch["chain"]) - 1
    start_host, end_host = _strip_www(start.hostname), _strip_www(final.hostname)
    if fetch["redirect_loop"] or fetch["too_many_redirects"]:
        checks.append(_check("Redirect behaviour", "Response", "fail",
                             "Redirect loop detected." if fetch["redirect_loop"]
                             else f"More than {MAX_REDIRECTS} redirects.", 5,
                             "Simplify the redirect chain to a single hop."))
    elif start_host != end_host:
        checks.append(_check("Redirect behaviour", "Response", "warn",
                             f"Redirected to a different domain ({final.hostname}) after {hops} hop(s).", 5,
                             "Confirm the redirect to another domain is intentional."))
    elif hops >= 3:
        checks.append(_check("Redirect behaviour", "Response", "warn",
                             f"{hops} redirects before the final page.", 5,
                             "Reduce the redirect chain; it slows pages and adds risk."))
    else:
        checks.append(_check("Redirect behaviour", "Response", "pass",
                             "No redirects." if hops == 0 else f"{hops} redirect(s), same domain.", 5))

    # 10. URL safety / phishing heuristics (10)
    lvl = phishing["level"]
    checks.append(_check("URL safety (phishing heuristics)", "URL",
                         {"Low": "pass", "Medium": "warn", "High": "fail"}[lvl],
                         f"Phishing indicator score {phishing['score']}/100 ({lvl} risk).", 10,
                         "Review the phishing indicators below; avoid suspicious URL patterns."))

    total, maximum = sum(c["points"] for c in checks), sum(c["max_points"] for c in checks)
    score = round(total / maximum * 100)
    shown = ["server", "x-powered-by", "strict-transport-security", "content-security-policy",
             "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"]

    return {
        "url": start_url,
        "final_url": final_url,
        "hostname": final.hostname,
        "status_code": code,
        "response_ms": fetch["response_ms"],
        "redirect_chain": fetch["chain"],
        "ssl": ssl_info,
        "headers": {k: h[k] for k in shown if k in h},
        "checks": checks,
        "passed": sum(c["status"] == "pass" for c in checks),
        "warnings": sum(c["status"] == "warn" for c in checks),
        "failed": sum(c["status"] == "fail" for c in checks),
        "score": score,
        "risk": _risk_level(score, lvl),
        "phishing": phishing,
    }
