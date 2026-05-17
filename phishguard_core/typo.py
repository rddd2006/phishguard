"""
Typosquatting and brand impersonation detection for PhishGuard.

Uses Levenshtein distance, homoglyph replacement, and common
character substitution patterns to detect brand abuse.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

try:
    from rapidfuzz.distance import Levenshtein
    from rapidfuzz import fuzz
    _RAPIDFUZZ = True
except ImportError:
    _RAPIDFUZZ = False

# ─── Homoglyph / substitution map ────────────────────────────────────────────
HOMOGLYPHS: dict[str, list[str]] = {
    "a": ["@", "4"],
    "e": ["3"],
    "i": ["1", "l", "!"],
    "l": ["1", "i"],
    "o": ["0"],
    "s": ["5", "$"],
    "t": ["7"],
    "g": ["9"],
    "b": ["6"],
}

_DEFAULT_BRANDS_PATH = Path(__file__).parent.parent / "data" / "brands" / "brands.json"


def _load_brands(path: Path = _DEFAULT_BRANDS_PATH) -> list[dict]:
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return []


def _normalize_for_compare(s: str) -> str:
    """Lowercase and strip TLD for loose matching."""
    return re.sub(r"\.[a-z]{2,}$", "", s.lower())


def _apply_homoglyphs(domain: str) -> str:
    """Replace homoglyphs with canonical characters for comparison."""
    result = domain.lower()
    for canonical, substitutes in HOMOGLYPHS.items():
        for sub in substitutes:
            result = result.replace(sub, canonical)
    return result


def _levenshtein_distance(a: str, b: str) -> int:
    if _RAPIDFUZZ:
        return Levenshtein.distance(a, b)
    # Fallback pure-Python DP
    m, n = len(a), len(b)
    dp = list(range(n + 1))
    for i in range(1, m + 1):
        prev, dp[0] = dp[0], i
        for j in range(1, n + 1):
            temp = dp[j]
            dp[j] = prev if a[i - 1] == b[j - 1] else 1 + min(prev, dp[j], dp[j - 1])
            prev = temp
    return dp[n]


def _similarity_ratio(a: str, b: str) -> float:
    if _RAPIDFUZZ:
        return fuzz.ratio(a, b) / 100.0
    # Simple character-overlap fallback
    if not a or not b:
        return 0.0
    common = sum(c in b for c in a)
    return (2.0 * common) / (len(a) + len(b))


@dataclass
class TyposquatResult:
    detected: bool
    matched_brand: str = ""
    brand_domain: str = ""
    similarity: float = 0.0
    distance: int = -1
    pattern: str = ""


def detect_typosquatting(
    hostname: str,
    registered_domain: str,
    brands: Optional[list[dict]] = None,
    distance_threshold: int = 2,
    similarity_threshold: float = 0.80,
) -> TyposquatResult:
    """
    Check whether a domain is typosquatting a known brand.

    Does NOT flag the legitimate brand domain itself.
    """
    if brands is None:
        brands = _load_brands()

    candidate = _normalize_for_compare(registered_domain or hostname)
    candidate_normalized = _apply_homoglyphs(candidate)

    best: Optional[TyposquatResult] = None

    for entry in brands:
        brand_name: str = entry.get("brand", "")
        brand_domain: str = entry.get("domain", "")
        brand_base = _normalize_for_compare(brand_domain)

        # Skip exact legitimate match
        if registered_domain.lower() == brand_domain.lower():
            continue
        if hostname.lower() == brand_domain.lower():
            continue

        # Homoglyph-normalize candidate
        candidate_hg = _apply_homoglyphs(candidate)
        brand_hg = _apply_homoglyphs(brand_base)

        dist = _levenshtein_distance(candidate_hg, brand_hg)
        sim = _similarity_ratio(candidate_hg, brand_hg)

        pattern = ""
        matched = False

        # Levenshtein-based match
        if dist <= distance_threshold and dist > 0:
            matched = True
            pattern = "character_substitution" if candidate_normalized != candidate else "edit_distance"

        # High similarity
        elif sim >= similarity_threshold:
            matched = True
            pattern = "high_similarity"

        # Prefix / suffix brand abuse: brand token embedded in domain
        elif brand_base in candidate and candidate != brand_base:
            matched = True
            sim = max(sim, 0.70)
            pattern = "brand_in_domain"

        # Homoglyph swap
        elif candidate_hg == brand_hg and candidate != brand_base:
            matched = True
            sim = 0.99
            pattern = "homoglyph"

        if matched:
            result = TyposquatResult(
                detected=True,
                matched_brand=brand_name,
                brand_domain=brand_domain,
                similarity=round(sim, 3),
                distance=dist,
                pattern=pattern,
            )
            if best is None or sim > best.similarity:
                best = result

    return best or TyposquatResult(detected=False)
