"""Public registration details for the submitted website, independent of TLS."""
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests
import urllib3
import tldextract

from .security_checks import ScanError, validate_url

# Use the bundled public suffix list without fetching updates on each install.
extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def event_time(record, action):
    for event in record.get("events") or []:
        if event.get("eventAction") == action:
            try:
                date = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                if date.tzinfo:
                    return date.astimezone(timezone.utc)
            except (ValueError, KeyError, AttributeError):
                continue
    return None


def registrar_name(record):
    for entity in record.get("entities") or []:
        if "registrar" in (entity.get("roles") or []):
            card = entity.get("vcardArray") or []
            if len(card) > 1:
                for field in card[1]:
                    if len(field) >= 4 and field[0] == "fn":
                        return field[3]
            return entity.get("handle")
    return None


def lookup_domain(value):
    try:
        parsed = urlsplit(validate_url(value))
        if parsed.username is not None:
            return {"error": "Remove login details from the URL and try again."}
        host = parsed.hostname.lower().rstrip(".")
        domain = extract(host).top_domain_under_public_suffix
    except (ScanError, ValueError):
        domain = None
    if not domain:
        return {"error": "Enter a public domain name such as example.com."}

    now = datetime.now(timezone.utc)
    details = {"host": host, "name": domain, "checked": now.strftime("%Y-%m-%d %H:%M UTC")}
    try:
        response = requests.get("https://rdap.org/domain/" + domain, timeout=(3, 5), allow_redirects=False,
                                headers={"Accept": "application/rdap+json, application/json"})
        if response.status_code in (301,302,303,307,308):
            # Registry referrals must use the same defensive outbound checks.
            from .security_checks import check_host_allowed
            from urllib.parse import urljoin
            location = urlsplit(validate_url(urljoin("https://rdap.org/",response.headers["Location"])))
            if location.scheme != "https" or location.username is not None or location.port not in (None,443):
                raise ValueError("Invalid referral")
            with urllib3.HTTPSConnectionPool(check_host_allowed(location.hostname),443,
                    server_hostname=location.hostname,assert_hostname=location.hostname,cert_reqs="CERT_REQUIRED") as pool:
                with pool.urlopen("GET",location.path, headers={"Host":location.hostname},
                         redirect=False,retries=False,timeout=4,preload_content=False) as referred:
                    if referred.status != 200:
                        raise ValueError("RDAP referral unavailable")
                    import json
                    record = json.loads(referred.read(1024*1024))
        elif response.status_code == 404:
            return dict(details, error="No public registration record was found for this domain.")
        else:
            response.raise_for_status()
            record = response.json()
        if record.get("ldhName", "").lower().rstrip(".") != domain:
            raise ValueError("Unexpected domain in registry response")
        created = event_time(record, "registration")
        updated = event_time(record, "last changed")
        expiry = event_time(record, "expiration")
        details.update(
            registrar=registrar_name(record),
            registered=created.date().isoformat() if created else None,
            updated=updated.date().isoformat() if updated else None,
            expiry=expiry.strftime("%Y-%m-%d %H:%M UTC") if expiry else None,
            days_left=(expiry.date() - now.date()).days if expiry else None,
            past_expiry=expiry <= now if expiry else None,
            status=record.get("status") or [],
            nameservers=sorted({ns["ldhName"].lower() for ns in record.get("nameservers") or []
                                if ns.get("ldhName")}),
        )
    except (ScanError, urllib3.exceptions.HTTPError, OSError, requests.RequestException, ValueError, TypeError, AttributeError, KeyError, IndexError):
        details["error"] = "Registration details are unavailable. Try again later or check with your registrar."
    return details
