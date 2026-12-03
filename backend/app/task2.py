"""Policy, explainable scoring and bounded cache for the local Task 2 API."""
import time
from collections import OrderedDict
from urllib.parse import urlsplit

from sqlalchemy import select

from .database import ListEntry
from .features import FEATURE_NAMES, extract_features, reasons_for

CACHE = OrderedDict()
MAX_CACHE = 1024
TTL_SECONDS = 300
FEATURE_REASONS = {
    "host_is_ip": "The link uses an IP address as its host.",
    "punycode": "The domain contains internationalized encoding.",
    "brand_lookalike": "The domain closely resembles a commonly impersonated brand.",
    "suspicious_words": "The URL contains account or verification wording.",
    "percent_count": "The URL contains encoded characters.",
    "encoded_sequence": "The URL contains encoded separators or symbols.",
    "subdomain_count": "The domain contains multiple subdomains.",
    "url_length": "The link is unusually long.",
    "host_length": "The hostname length contributes to the model's risk estimate.",
    "digit_count": "The URL contains a number of digits that contributes to the risk estimate.",
    "entropy": "The URL's character pattern contributes to the risk estimate.",
    "hyphen_count": "The URL contains multiple hyphens.",
    "path_length": "The URL path length contributes to the model's risk estimate.",
    "question_count": "The URL contains query parameters.",
    "equals_count": "The URL contains query key-value parameters.",
    "at_count": "The URL contains an '@' symbol.",
    "tld_length": "The top-level domain length contributes to the model's risk estimate.",
    "host_digit_ratio": "The hostname contains an elevated proportion of digits.",
}
DIRECTIONAL_HIGH_ONLY = {
    "host_is_ip", "punycode", "brand_lookalike", "suspicious_words",
    "percent_count", "encoded_sequence", "subdomain_count", "url_length",
    "host_length", "digit_count", "entropy", "hyphen_count", "path_length",
    "question_count", "equals_count", "at_count", "tld_length", "host_digit_ratio",
}


def _reason_for_perturbation(name: str, value: float, median: float) -> str | None:
    if name == "https" and value < median:
        return "The link uses unencrypted HTTP instead of HTTPS."
    if name in DIRECTIONAL_HIGH_ONLY:
        return FEATURE_REASONS[name] if value > median else None
    return FEATURE_REASONS.get(name)


def match_entry(session, host):
    """Exact host or an explicitly enabled suffix; allow takes precedence."""
    entries = session.scalars(select(ListEntry).where(ListEntry.kind.in_(["allow", "block"]))).all()
    matches = [e for e in entries if host == e.host or (e.include_subdomains and host.endswith("." + e.host))]
    return min(matches, key=lambda e: (0 if e.kind == "allow" else 1, -len(e.host))) if matches else None


def explain(bundle, url, risk):
    """One-feature-at-a-time model score change against training medians.

    This is a local perturbation explanation, not a causal claim.
    """
    canonicalize_www = bool(bundle.get("canonicalize_www", False))
    features = extract_features(url, canonicalize_www=canonicalize_www)[:len(bundle.get("feature_names", FEATURE_NAMES))]
    baseline = bundle.get("feature_medians")
    if baseline is None:
        return reasons_for(url)
    contributions = []
    for i, median in enumerate(baseline):
        if features[i] == median:
            continue
        changed = features.copy()
        changed[i] = median
        delta = risk - float(bundle["model"].predict_proba([changed])[0][1])
        if delta > 0.03:
            message = _reason_for_perturbation(FEATURE_NAMES[i], features[i], median)
            if message:
                contributions.append((delta, message))
    messages = [msg for _, msg in sorted(contributions, reverse=True)]
    if risk >= bundle.get("threshold", 0.5):
        return messages[:3] or ["The trained model assigns this URL a high phishing probability; no single lexical feature dominates."]
    return ["The trained model found no strong URL-only evidence of phishing."]


def score(bundle, url):
    now = time.monotonic()
    key = (bundle["version"], url)
    hit = CACHE.get(key)
    if hit and now - hit[0] < TTL_SECONDS:
        CACHE.move_to_end(key)
        return hit[1]
    canonicalize_www = bool(bundle.get("canonicalize_www", False))
    features = extract_features(url, canonicalize_www=canonicalize_www)[:len(bundle.get("feature_names", FEATURE_NAMES))]
    risk = float(bundle["model"].predict_proba([features])[0][1])
    result = (risk, explain(bundle, url, risk))
    CACHE[key] = (now, result)
    if len(CACHE) > MAX_CACHE:
        CACHE.popitem(last=False)
    return result


def classify(bundle, session, url):
    host = urlsplit(url).hostname or ""
    entry = match_entry(session, host)
    if entry:
        if entry.kind == "allow":
            return "safe", 0.0, ["An administrator allowed this domain."]
        return "blocked", 1.0, ["An administrator blocked this domain."]
    risk, reasons = score(bundle, url)
    return ("phishing" if risk >= bundle.get("threshold", 0.5) else "safe"), risk, reasons
