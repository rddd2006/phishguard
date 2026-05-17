"""
Risk scoring engine for PhishGuard.

Combines ML probability with CTI, WHOIS, DNS, and structural signals
into a 0–100 final risk score and verdict.
"""

from __future__ import annotations

from typing import Optional


VERDICT_BENIGN     = "benign"
VERDICT_SUSPICIOUS = "suspicious"
VERDICT_MALICIOUS  = "malicious"
VERDICT_UNKNOWN    = "unknown"


def compute_risk_score(
    ml_score: Optional[float] = None,
    urlhaus_hit: bool = False,
    urlhaus_malicious: bool = False,
    virustotal_malicious: int = 0,
    domain_age_days: Optional[int] = None,
    typosquatting_detected: bool = False,
    has_obfuscation: bool = False,
    is_ip_hostname: bool = False,
    is_shortener: bool = False,
    suspicious_keyword_count: int = 0,
    whois_missing: bool = False,
    dns_failed: bool = False,
) -> dict:
    """
    Compute final risk score (0–100) and verdict.

    Returns a dict with:
      - ml_component
      - cti_component
      - final_risk_score
      - verdict
      - reasons (list of str)
    """
    reasons: list[str] = []
    score = 0

    # ── ML component (up to 60 pts) ──────────────────────────────────────────
    ml_pts = 0
    if ml_score is not None:
        ml_pts = int(ml_score * 60)
        if ml_score >= 0.8:
            reasons.append("High ML phishing probability")
        elif ml_score >= 0.5:
            reasons.append("Moderate ML phishing probability")
        else:
            reasons.append("Low ML phishing probability")
    else:
        reasons.append("ML model unavailable")

    # ── CTI component ─────────────────────────────────────────────────────────
    cti_pts = 0

    if urlhaus_hit:
        cti_pts += 35
        reasons.append("URLhaus match found")

    if virustotal_malicious >= 5:
        cti_pts += 35
        reasons.append(f"VirusTotal: {virustotal_malicious} engines flagged as malicious")
    elif virustotal_malicious >= 1:
        cti_pts += 20
        reasons.append(f"VirusTotal: {virustotal_malicious} engine(s) flagged as malicious")

    # ── Domain age ────────────────────────────────────────────────────────────
    if domain_age_days is not None:
        if domain_age_days < 7:
            cti_pts += 15
            reasons.append("Domain registered less than 7 days ago")
        elif domain_age_days < 30:
            cti_pts += 10
            reasons.append("Domain registered less than 30 days ago")
        elif domain_age_days < 180:
            cti_pts += 5
            reasons.append("Domain registered less than 6 months ago")
    else:
        if whois_missing:
            cti_pts += 5
            reasons.append("WHOIS information unavailable")

    # ── Structural / obfuscation signals ─────────────────────────────────────
    if typosquatting_detected:
        cti_pts += 15
        reasons.append("Typosquatting indicators detected")

    if has_obfuscation:
        cti_pts += 10
        reasons.append("Heavy URL obfuscation detected")

    if is_ip_hostname:
        cti_pts += 10
        reasons.append("IP address used as hostname")

    if is_shortener:
        cti_pts += 8
        reasons.append("URL shortener service detected")

    if suspicious_keyword_count >= 3:
        cti_pts += 5
        reasons.append(f"{suspicious_keyword_count} suspicious keywords found")
    elif suspicious_keyword_count > 0:
        reasons.append(f"Suspicious keyword found ({suspicious_keyword_count})")

    if dns_failed:
        cti_pts += 5
        reasons.append("DNS resolution failed")

    # ── If no suspicious signals at all ──────────────────────────────────────
    if cti_pts == 0 and ml_pts < 10:
        reasons.append("No known malicious threat intelligence matches")

    # ── Combine ───────────────────────────────────────────────────────────────
    raw_score = ml_pts + cti_pts
    final_score = min(raw_score, 100)

    # ── Override rules ────────────────────────────────────────────────────────
    if urlhaus_malicious or virustotal_malicious >= 5:
        final_score = max(final_score, 85)

    if urlhaus_hit and final_score < 40:
        final_score = 40  # force at least suspicious

    # ── Verdict ───────────────────────────────────────────────────────────────
    if final_score >= 70:
        verdict = VERDICT_MALICIOUS
    elif final_score >= 40:
        verdict = VERDICT_SUSPICIOUS
    elif ml_score is None and cti_pts == 0:
        verdict = VERDICT_UNKNOWN
    else:
        verdict = VERDICT_BENIGN

    return {
        "ml_component": ml_pts,
        "cti_component": cti_pts,
        "final_risk_score": final_score,
        "verdict": verdict,
        "reasons": reasons,
    }
