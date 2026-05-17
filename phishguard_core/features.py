"""
URL feature extraction for PhishGuard.

THIS MODULE IS THE SINGLE SOURCE OF TRUTH FOR FEATURE EXTRACTION.
It is used by both ml/train.py and backend/app/services/model_service.py.
Do NOT duplicate feature logic elsewhere.
"""

from __future__ import annotations

import re
import string
from typing import Any

from phishguard_core.entropy import shannon_entropy
from phishguard_core.normalization import NormalizedURL, normalize_url, URL_SHORTENER_DOMAINS

# ─── Suspicious keyword list ─────────────────────────────────────────────────
SUSPICIOUS_KEYWORDS: list[str] = [
    "login", "signin", "verify", "verification", "secure", "account",
    "update", "confirm", "password", "bank", "billing", "wallet",
    "support", "limited", "unlock", "reset", "security", "auth",
    "invoice", "payment", "credential", "validate", "authenticate",
    "recover", "suspend", "alert", "urgent", "notice",
]

# ─── Known brand tokens (subset; full list loaded from brands.json in services) ─
BRAND_TOKENS: list[str] = [
    "paypal", "microsoft", "google", "amazon", "apple", "facebook",
    "netflix", "bankofamerica", "chase", "wellsfargo", "twitter",
    "instagram", "linkedin", "dropbox", "adobe", "steam", "dhl",
    "fedex", "ups", "usps", "coinbase", "binance", "outlook",
]


def _count_char(text: str, char: str) -> int:
    return text.count(char)


def extract_features(url: str | NormalizedURL) -> dict[str, Any]:
    """
    Extract lexical and structural features from a URL.

    Accepts either a raw URL string or a pre-computed NormalizedURL.
    Returns a flat dictionary of feature name → value.

    IMPORTANT: Feature names and order must match feature_columns.json
    generated during training.
    """
    if isinstance(url, str):
        norm = normalize_url(url)
    else:
        norm = url

    full = norm.normalized or norm.raw
    hostname = norm.hostname or ""
    path = norm.path or ""
    query = norm.query or ""
    full_lower = full.lower()

    # ── Length features ───────────────────────────────────────────────────────
    url_length = len(full)
    hostname_length = len(hostname)
    path_length = len(path)
    query_length = len(query)

    # ── Character count features ──────────────────────────────────────────────
    num_dots           = _count_char(full, ".")
    num_hyphens        = _count_char(full, "-")
    num_underscores    = _count_char(full, "_")
    num_slashes        = _count_char(full, "/")
    num_question_marks = _count_char(full, "?")
    num_equals         = _count_char(full, "=")
    num_ampersands     = _count_char(full, "&")
    num_at_symbols     = _count_char(full, "@")
    num_percent_symbols = _count_char(full, "%")
    num_digits         = sum(c.isdigit() for c in full)

    # ── Ratio features ────────────────────────────────────────────────────────
    length_safe = max(url_length, 1)
    digit_ratio        = num_digits / length_safe
    letter_ratio       = sum(c.isalpha() for c in full) / length_safe
    special_char_ratio = sum(c in string.punctuation for c in full) / length_safe

    # ── Entropy ───────────────────────────────────────────────────────────────
    entropy = shannon_entropy(hostname)

    # ── Protocol/structure ────────────────────────────────────────────────────
    has_https   = int(norm.scheme == "https")
    has_http    = int(norm.scheme == "http")
    has_ip_hostname = int(norm.is_ip_hostname)
    has_port    = int(norm.port is not None)

    # ── Subdomain features ────────────────────────────────────────────────────
    subdomain_count = len(norm.subdomain.split(".")) if norm.subdomain else 0

    # ── TLD features ──────────────────────────────────────────────────────────
    tld_length = len(norm.tld)

    # ── Path features ─────────────────────────────────────────────────────────
    path_depth = len([p for p in path.split("/") if p])

    # ── Query features ────────────────────────────────────────────────────────
    query_param_count = len(query.split("&")) if query else 0

    # ── Encoding/obfuscation ──────────────────────────────────────────────────
    has_punycode       = int(norm.has_punycode)
    has_url_encoding   = int(norm.has_url_encoding)
    encoding_count     = norm.encoding_count
    has_double_slash_redirect = int(norm.has_double_slash_redirect)

    # ── Suspicious keywords ───────────────────────────────────────────────────
    kw_hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_lower]
    has_suspicious_keyword  = int(len(kw_hits) > 0)
    suspicious_keyword_count = len(kw_hits)

    # ── URL shortener ─────────────────────────────────────────────────────────
    has_shortener_domain = int(norm.is_shortener)

    # ── Brand token in non-brand domain ──────────────────────────────────────
    contains_brand_token = int(
        any(brand in full_lower for brand in BRAND_TOKENS)
        and not any(hostname.endswith(f"{brand}.com") for brand in BRAND_TOKENS)
    )

    return {
        "url_length":               url_length,
        "hostname_length":          hostname_length,
        "path_length":              path_length,
        "query_length":             query_length,
        "num_dots":                 num_dots,
        "num_hyphens":              num_hyphens,
        "num_underscores":          num_underscores,
        "num_slashes":              num_slashes,
        "num_question_marks":       num_question_marks,
        "num_equals":               num_equals,
        "num_ampersands":           num_ampersands,
        "num_at_symbols":           num_at_symbols,
        "num_percent_symbols":      num_percent_symbols,
        "num_digits":               num_digits,
        "digit_ratio":              digit_ratio,
        "letter_ratio":             letter_ratio,
        "special_char_ratio":       special_char_ratio,
        "entropy":                  entropy,
        "has_https":                has_https,
        "has_http":                 has_http,
        "has_ip_hostname":          has_ip_hostname,
        "has_port":                 has_port,
        "subdomain_count":          subdomain_count,
        "tld_length":               tld_length,
        "path_depth":               path_depth,
        "query_param_count":        query_param_count,
        "has_punycode":             has_punycode,
        "has_url_encoding":         has_url_encoding,
        "encoding_count":           encoding_count,
        "has_double_slash_redirect": has_double_slash_redirect,
        "has_suspicious_keyword":   has_suspicious_keyword,
        "suspicious_keyword_count": suspicious_keyword_count,
        "has_shortener_domain":     has_shortener_domain,
        "contains_brand_token":     contains_brand_token,
    }


# Ordered list of feature column names — must match training order
FEATURE_COLUMNS: list[str] = list(extract_features("http://example.com").keys())
