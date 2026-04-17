"""
URL feature extraction module.
Extracts lexical and statistical features without making external network calls,
so it is fast, offline-friendly, and production-safe.
"""
import re
import math
from urllib.parse import urlparse
from typing import Dict

# Common suspicious keywords in phishing URLs
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "confirm", "banking", "paypal", "ebay", "amazon", "apple",
    "microsoft", "google", "support", "password", "credential",
    "wallet", "invoice", "suspended", "unusual", "activity"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "adf.ly", "tiny.cc", "shorte.st"
]


def _entropy(s: str) -> float:
    """Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = {c: s.count(c) / len(s) for c in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())


def extract_url_features(url: str) -> Dict[str, float]:
    """
    Extract a rich feature vector from a URL.
    Returns a dictionary of feature_name -> numeric_value.
    """
    parsed = urlparse(url if "://" in url else "http://" + url)
    domain = parsed.netloc or ""
    path = parsed.path or ""
    query = parsed.query or ""
    full = url

    # Strip www
    domain_clean = re.sub(r"^www\.", "", domain)

    # ---- Length features ----
    feat = {
        "url_length": len(full),
        "domain_length": len(domain_clean),
        "path_length": len(path),
        "query_length": len(query),

        # ---- Count features ----
        "num_dots": full.count("."),
        "num_hyphens": full.count("-"),
        "num_underscores": full.count("_"),
        "num_slashes": full.count("/"),
        "num_at_signs": full.count("@"),
        "num_question_marks": full.count("?"),
        "num_ampersands": full.count("&"),
        "num_equals": full.count("="),
        "num_percent": full.count("%"),
        "num_digits_in_url": sum(c.isdigit() for c in full),
        "num_subdomains": len(domain_clean.split(".")) - 1,
        "num_params": len(query.split("&")) if query else 0,
        "num_fragments": 1 if parsed.fragment else 0,

        # ---- Ratio features ----
        "digit_ratio": sum(c.isdigit() for c in full) / max(len(full), 1),
        "letter_ratio": sum(c.isalpha() for c in full) / max(len(full), 1),
        "special_char_ratio": sum(not c.isalnum() for c in full) / max(len(full), 1),

        # ---- Entropy features ----
        "url_entropy": _entropy(full),
        "domain_entropy": _entropy(domain_clean),

        # ---- Structural flags ----
        "has_ip_address": int(bool(re.match(
            r"^\d{1,3}(\.\d{1,3}){3}$", domain_clean))),
        "uses_https": int(parsed.scheme == "https"),
        "has_port": int(bool(parsed.port)),
        "is_url_shortener": int(any(s in domain for s in SHORTENERS)),
        "has_double_slash_redirect": int("//" in path),
        "has_hex_encoding": int("%2" in url.lower() or "%3" in url.lower()),

        # ---- Keyword features ----
        "suspicious_keyword_count": sum(kw in url.lower() for kw in SUSPICIOUS_KEYWORDS),
        "has_login_keyword": int(any(k in url.lower() for k in ["login", "signin", "logon"])),
        "has_brand_keyword": int(any(k in url.lower() for k in [
            "paypal", "ebay", "amazon", "apple", "microsoft", "google", "facebook"])),

        # ---- TLD features ----
        "tld_length": len(domain_clean.split(".")[-1]) if "." in domain_clean else 0,
        "is_suspicious_tld": int(domain_clean.split(".")[-1] in [
            "xyz", "top", "club", "work", "tk", "ml", "ga", "cf", "gq", "pw"]),
    }

    return feat
