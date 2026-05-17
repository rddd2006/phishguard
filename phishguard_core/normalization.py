"""
URL normalization and decoding for PhishGuard.

Handles percent-encoding, punycode, IDNA, and structural parsing.
Treats all submitted URLs as untrusted input — never makes live HTTP requests.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Optional

try:
    import tldextract
    _TLDEXTRACT_AVAILABLE = True
except ImportError:
    _TLDEXTRACT_AVAILABLE = False

try:
    import idna as idna_lib
    _IDNA_AVAILABLE = True
except ImportError:
    _IDNA_AVAILABLE = False


URL_SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at",
    "tiny.cc", "shorte.st", "adf.ly", "bc.vc", "su.pr",
}

MAX_DECODE_ROUNDS = 3

_TLD_EXTRACTOR = None
if _TLDEXTRACT_AVAILABLE:
    # Stay offline-safe and avoid writes outside the workspace by using the
    # bundled snapshot instead of live suffix-list refreshes.
    _TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


@dataclass
class NormalizedURL:
    raw: str
    normalized: str = ""
    decoded: str = ""
    scheme: str = ""
    hostname: str = ""
    port: Optional[int] = None
    path: str = ""
    query: str = ""
    fragment: str = ""
    registered_domain: str = ""
    subdomain: str = ""
    tld: str = ""
    is_ip_hostname: bool = False
    has_punycode: bool = False
    has_url_encoding: bool = False
    encoding_count: int = 0
    has_at_symbol: bool = False
    has_double_slash_redirect: bool = False
    is_shortener: bool = False
    nested_url_in_query: bool = False
    errors: list[str] = field(default_factory=list)
    parse_failed: bool = False


def _safe_decode_percent(url: str, rounds: int = MAX_DECODE_ROUNDS) -> tuple[str, int]:
    """Decode percent-encoding up to `rounds` times. Returns (decoded, count)."""
    count = 0
    prev = None
    current = url
    for _ in range(rounds):
        prev = current
        try:
            decoded = urllib.parse.unquote(current, errors="replace")
        except Exception:
            break
        if decoded == prev:
            break
        current = decoded
        count += 1
    return current, count


def _decode_punycode_host(hostname: str) -> tuple[str, bool]:
    """Convert punycode/IDNA hostname to unicode. Returns (decoded, had_punycode)."""
    if "xn--" not in hostname.lower():
        return hostname, False
    try:
        if _IDNA_AVAILABLE:
            decoded = idna_lib.decode(hostname.encode("ascii")).decode("utf-8")
        else:
            labels = hostname.split(".")
            decoded_labels = []
            for label in labels:
                if label.lower().startswith("xn--"):
                    try:
                        decoded_labels.append(label.encode("ascii").decode("idna"))
                    except Exception:
                        decoded_labels.append(label)
                else:
                    decoded_labels.append(label)
            decoded = ".".join(decoded_labels)
        return decoded, True
    except Exception:
        return hostname, True  # still flag as punycode even if decode fails


_IP_PATTERN = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}$|"           # IPv4
    r"^\[?[0-9a-fA-F:]+\]?$"              # IPv6 (rough)
)


def _extract_tld_info(hostname: str) -> tuple[str, str, str]:
    """Returns (subdomain, registered_domain, tld)."""
    if not _TLDEXTRACT_AVAILABLE:
        parts = hostname.split(".")
        if len(parts) >= 2:
            return ".".join(parts[:-2]), ".".join(parts[-2:]), parts[-1]
        return "", hostname, ""
    ext = _TLD_EXTRACTOR(hostname)
    registered = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else hostname
    return ext.subdomain, registered, ext.suffix


def normalize_url(raw_url: str) -> NormalizedURL:
    """
    Normalize a URL for safe analysis.

    Does NOT make any network requests.
    Returns a NormalizedURL with all structural fields populated.
    """
    result = NormalizedURL(raw=raw_url)

    url = raw_url.strip()
    if not url:
        result.parse_failed = True
        result.errors.append("Empty URL.")
        return result

    # Add scheme if missing. Prefer https for bare domains to avoid
    # penalizing common user input like "google.com".
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", url):
        url = "https://" + url

    # Check for @ symbol (credential abuse or obfuscation)
    if "@" in url:
        result.has_at_symbol = True

    # Check for double-slash redirect patterns
    if re.search(r"(?<!:)//[^/]", url):
        result.has_double_slash_redirect = True

    # Percent-decode (detect obfuscation)
    result.has_url_encoding = "%" in url
    decoded, rounds = _safe_decode_percent(url)
    result.encoding_count = rounds
    result.decoded = decoded

    # Parse with stdlib
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception as exc:
        result.parse_failed = True
        result.errors.append(f"URL parse error: {exc}")
        return result

    scheme = (parsed.scheme or "http").lower()
    hostname = (parsed.hostname or "").lower()
    result.scheme = scheme
    result.port = parsed.port
    result.path = parsed.path
    result.query = parsed.query
    # Strip fragment from normalized URL (fragments not sent to server)
    result.fragment = parsed.fragment

    # Punycode / IDNA decode
    decoded_hostname, had_punycode = _decode_punycode_host(hostname)
    result.has_punycode = had_punycode
    result.hostname = decoded_hostname

    # IP hostname detection
    result.is_ip_hostname = bool(_IP_PATTERN.match(hostname))

    # Rebuild normalized URL
    netloc = decoded_hostname
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    result.normalized = urllib.parse.urlunparse(
        (scheme, netloc, parsed.path, parsed.params, parsed.query, "")
    )

    # TLD extraction
    result.subdomain, result.registered_domain, result.tld = _extract_tld_info(decoded_hostname)

    # URL shortener detection
    result.is_shortener = result.registered_domain in URL_SHORTENER_DOMAINS or \
                          decoded_hostname in URL_SHORTENER_DOMAINS

    # Nested URL in query (e.g., redirect abuse)
    if result.query and re.search(r"https?%3A|https?://", result.query, re.IGNORECASE):
        result.nested_url_in_query = True

    return result
