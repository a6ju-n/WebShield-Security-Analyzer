"""Remove sensitive URL components before writing new assessments."""
from urllib.parse import urlsplit, urlunsplit


def redact_url(value):
    parsed = urlsplit(value)
    return urlunsplit((parsed.scheme, parsed.netloc.rsplit("@",1)[-1], parsed.path, "", ""))


def redact_scan(result):
    for key in ("url","final_url"):
        result[key] = redact_url(result[key])
    for hop in result.get("redirect_chain",[]):
        hop["url"] = redact_url(hop["url"])
    for name, value in list(result.get("headers",{}).items()):
        if name == "content-security-policy":
            result["headers"][name] = "Present (directive values omitted for privacy)"

