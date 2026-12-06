
from urllib.parse import urlparse
import ipaddress
import re

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "verification",
    "account", "update", "secure", "security",
    "password", "confirm", "authenticate",
    "wallet", "banking", "payment"
}


def is_ip_address(hostname):
    if not hostname:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def find_suspicious_keywords(url):
    url_lower = url.lower()

    return [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in url_lower
    ]


def analyze_url(url):
    parsed = urlparse(url)
    hostname = parsed.hostname

    suspicious_keywords = find_suspicious_keywords(url)

    return {
        "original_url": url,
        "scheme": parsed.scheme,
        "hostname": hostname,
        "port": parsed.port,
        "path": parsed.path,
        "query": parsed.query,
        "fragment": parsed.fragment,
        "url_length": len(url),
        "hostname_length": len(hostname) if hostname else 0,
        "uses_https": parsed.scheme.lower() == "https",
        "is_ip_address": is_ip_address(hostname),
        "suspicious_keywords": suspicious_keywords,
        "suspicious_keyword_count": len(suspicious_keywords),
        "has_at_symbol": "@" in url,
        "has_encoded_characters": bool(
            re.search(r"%[0-9a-fA-F]{2}", url)
        ),
        "has_double_slash_path": "//" in parsed.path
    }
