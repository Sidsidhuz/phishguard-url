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
}


def match_entry(session, host):
    """Exact host or an explicitly enabled suffix; allow takes precedence."""
    entries = session.scalars(select(ListEntry).where(ListEntry.kind.in_(["allow", "block"]))).all()
    matches = [e for e in entries if host == e.host or (e.include_subdomains and host.endswith("." + e.host))]
    return min(matches, key=lambda e: (0 if e.kind == "allow" else 1, -len(e.host))) if matches else None


def explain(bundle, url, risk):
    """One-feature-at-a-time model score change against training medians.

    This is a local perturbation explanation, not a causal claim.
    """
    features = extract_features(url)[:len(bundle.get("feature_names", FEATURE_NAMES))]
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
            contributions.append((delta, FEATURE_NAMES[i]))
    messages = [FEATURE_REASONS[name] for _, name in sorted(contributions, reverse=True) if name in FEATURE_REASONS]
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
    features = extract_features(url)[:len(bundle.get("feature_names", FEATURE_NAMES))]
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
