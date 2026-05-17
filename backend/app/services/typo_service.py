"""Backend wrapper for typosquatting detection."""

from __future__ import annotations

from phishguard_core.typo import detect_typosquatting, TyposquatResult


def analyze_typosquatting(hostname: str, registered_domain: str) -> dict:
    """Run typosquatting detection and return a serializable dict."""
    result: TyposquatResult = detect_typosquatting(hostname, registered_domain)
    return {
        "detected":       result.detected,
        "matched_brand":  result.matched_brand,
        "brand_domain":   result.brand_domain,
        "similarity":     result.similarity,
        "distance":       result.distance,
        "pattern":        result.pattern,
    }
