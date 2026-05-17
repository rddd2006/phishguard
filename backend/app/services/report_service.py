"""Threat report generation service."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Optional


RECOMMENDED_ACTIONS = {
    "benign":     "Allow",
    "suspicious": "Monitor or escalate for analyst review",
    "malicious":  "Block URL and investigate related infrastructure",
    "unknown":    "Manual review required",
}


def generate_report(scan: Any, enrichment: Any = None) -> dict:
    """
    Build a structured threat report from a Scan ORM object.
    """
    verdict = scan.verdict or "unknown"
    reasons = json.loads(scan.reasons_json or "[]")
    summary = json.loads(scan.summary_json or "{}")
    features = json.loads(scan.features_json or "{}")

    # Extract enrichment data
    urlhaus = {}
    virustotal = {}
    dns = {}
    whois = {}
    typo = {}
    if enrichment:
        urlhaus    = json.loads(enrichment.urlhaus_json or "{}")
        virustotal = json.loads(enrichment.virustotal_json or "{}")
        dns        = json.loads(enrichment.dns_json or "{}")
        whois      = json.loads(enrichment.whois_json or "{}")
        typo       = json.loads(enrichment.typosquatting_json or "{}")

    # IoC extraction
    iocs: dict = {"urls": [], "domains": [], "ips": [], "nameservers": []}
    if scan.normalized_url:
        iocs["urls"].append(scan.normalized_url)
    if scan.registered_domain:
        iocs["domains"].append(scan.registered_domain)
    for ip in dns.get("a_records", []):
        iocs["ips"].append(ip)
    for ns in dns.get("ns_records", []):
        iocs["nameservers"].append(ns)

    # Evidence
    evidence = []
    if urlhaus.get("hit"):
        evidence.append({
            "category": "threat_intelligence",
            "severity": "high",
            "source": "URLhaus",
            "message": "URL matched known malicious URLhaus entry.",
        })
    vt_mal = virustotal.get("malicious", 0)
    if vt_mal and vt_mal > 0:
        evidence.append({
            "category": "threat_intelligence",
            "severity": "high" if vt_mal >= 5 else "medium",
            "source": "VirusTotal",
            "message": f"{vt_mal} antivirus engines flagged this URL as malicious.",
        })
    if typo.get("detected"):
        evidence.append({
            "category": "impersonation",
            "severity": "high",
            "source": "Typosquatting Detector",
            "message": (
                f"Domain impersonates {typo.get('matched_brand', 'known brand')} "
                f"(similarity {typo.get('similarity', 0):.0%}, pattern: {typo.get('pattern', '')})."
            ),
        })
    age = whois.get("domain_age_days")
    if age is not None and age < 30:
        evidence.append({
            "category": "domain_reputation",
            "severity": "medium",
            "source": "WHOIS",
            "message": f"Domain is only {age} days old.",
        })
    if not dns.get("resolved"):
        evidence.append({
            "category": "dns",
            "severity": "medium",
            "source": "DNS",
            "message": "Domain does not resolve.",
        })

    # Executive summary
    if verdict == "malicious":
        summary_text = (
            f"The URL {scan.raw_url!r} was classified as MALICIOUS with a risk score of "
            f"{scan.final_risk_score}/100. "
            + " ".join(reasons[:3])
        )
    elif verdict == "suspicious":
        summary_text = (
            f"The URL {scan.raw_url!r} raised suspicious indicators (score {scan.final_risk_score}/100). "
            "Analyst review is recommended."
        )
    else:
        summary_text = (
            f"The URL {scan.raw_url!r} appears benign (score {scan.final_risk_score}/100). "
            "No significant threat indicators found."
        )

    return {
        "report_id":          str(uuid.uuid4()),
        "scan_id":            scan.id,
        "generated_at":       datetime.now(timezone.utc).isoformat(),
        "verdict":            verdict,
        "final_risk_score":   scan.final_risk_score,
        "executive_summary":  summary_text,
        "url_details": {
            "raw_url":         scan.raw_url,
            "normalized_url":  scan.normalized_url,
            "domain":          scan.hostname,
            "registered_domain": scan.registered_domain,
        },
        "ml_verdict": {
            "ml_score":      scan.ml_score,
            "ml_prediction": scan.ml_prediction,
        },
        "iocs":              iocs,
        "evidence":          evidence,
        "cti": {
            "urlhaus":     urlhaus,
            "virustotal":  virustotal,
        },
        "dns":               dns,
        "whois":             whois,
        "typosquatting":     typo,
        "recommended_action": RECOMMENDED_ACTIONS.get(verdict, "Manual review required"),
    }
