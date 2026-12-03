"""URL-only lexical features. Never fetch or resolve the URL being scored."""
import ipaddress
import math
from collections import Counter
from urllib.parse import urlsplit, urlunsplit

FEATURE_NAMES = (
    "url_length", "host_length", "path_length", "dot_count", "hyphen_count",
    "digit_count", "at_count", "question_count", "equals_count", "slash_count",
    "subdomain_count", "host_is_ip", "https", "entropy", "suspicious_words",
    "punycode", "percent_count",
    "brand_lookalike", "tld_length", "encoded_sequence", "host_digit_ratio",
)
WORDS = ("login", "verify", "account", "secure", "update", "password", "wallet", "signin")
BRANDS = ("google", "microsoft", "paypal", "amazon", "apple", "facebook")


def _distance_one(a: str, b: str) -> bool:
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    short, long = sorted((a, b), key=len)
    return any(short == long[:i] + long[i + 1:] for i in range(len(long)))


def brand_lookalike(host: str) -> bool:
    labels = host.lower().split(".")
    return any(label != brand and _distance_one(label, brand)
               for label in labels[:-1] for brand in BRANDS)


def normalize_url(value: str) -> str:
    if not isinstance(value, str) or len(value) > 2048 or len(value) < 4:
        raise ValueError("URL must contain 4 to 2048 characters")
    value = value.strip()
    if any(ord(c) < 32 or c.isspace() for c in value):
        raise ValueError("URL contains whitespace or control characters")
    parts = urlsplit(value)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError("Only absolute HTTP(S) URLs are supported")
    if parts.username or parts.password:
        raise ValueError("URLs containing credentials are unsupported")
    try:
        host = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        port = parts.port
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Invalid host or port") from exc
    if not host or "." not in host and not _is_ip(host):
        raise ValueError("A fully qualified host is required")
    if ":" in host:
        host = f"[{host}]"
    authority = host + (f":{port}" if port and port != (443 if parts.scheme.lower() == "https" else 80) else "")
    return urlunsplit((parts.scheme.lower(), authority, parts.path or "/", parts.query, ""))


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def extract_features(value: str, canonicalize_www: bool = True) -> list[float]:
    url = normalize_url(value)
    parts = urlsplit(url)
    host = parts.hostname or ""
    if canonicalize_www and host.startswith("www."):
        host = host[4:]
        netloc = host + (f":{parts.port}" if parts.port else "")
        url = urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))
    counts = Counter(url)
    entropy = -sum((n / len(url)) * math.log2(n / len(url)) for n in counts.values())
    return [
        len(url), len(host), len(parts.path), url.count("."), url.count("-"),
        sum(c.isdigit() for c in url), url.count("@"), url.count("?"),
        url.count("="), url.count("/"), max(0, host.count(".") - 1),
        int(_is_ip(host)), int(parts.scheme == "https"), entropy,
        sum(word in url.lower() for word in WORDS), int("xn--" in host), url.count("%"),
        int(brand_lookalike(host)), len(host.rsplit(".", 1)[-1]),
        int("%2f" in url.lower() or "%3a" in url.lower() or "%40" in url.lower()),
        sum(c.isdigit() for c in host) / max(1, len(host)),
    ]


def reasons_for(value: str) -> list[str]:
    url = normalize_url(value)
    host = urlsplit(url).hostname or ""
    reasons = []
    if _is_ip(host):
        reasons.append("The link uses an IP address instead of a domain name.")
    if "xn--" in host:
        reasons.append("The domain uses an encoded internationalized spelling.")
    if any(word in url.lower() for word in WORDS):
        reasons.append("The link contains account or verification words often seen in phishing links.")
    if url.count("%") >= 3:
        reasons.append("The link contains multiple encoded characters.")
    if brand_lookalike(host):
        reasons.append("The domain spelling closely resembles a commonly impersonated brand.")
    return reasons or ["No strong suspicious URL patterns were detected."]
