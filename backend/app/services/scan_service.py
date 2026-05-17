"""
Scan orchestration service.

Coordinates: URL normalization → feature extraction → ML inference
→ CTI lookups → DNS → WHOIS → typosquatting → risk scoring → persistence.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from typing import Optional

from sqlalchemy.orm import Session

from phishguard_core.features import extract_features
from phishguard_core.normalization import normalize_url

from backend.app.db import crud
from backend.app.services import model_service, scoring_service
from backend.app.services.dns_service import query_dns
from backend.app.services.report_service import generate_report
from backend.app.services.typo_service import analyze_typosquatting
from backend.app.services.urlhaus_service import query_urlhaus
from backend.app.services.virustotal_service import query_virustotal
from backend.app.services.whois_service import query_whois

logger = logging.getLogger("phishguard.scan")


async def run_scan(
    db: Session,
    raw_url: str,
    include_live_cti: bool = False,
) -> dict:
    """
    Full scan pipeline. Returns the scan response dict.
    """
    scan_id = str(uuid.uuid4())
    t_start = time.monotonic()

    # ── Normalize URL ────────────────────────────────────────────────────────
    norm = normalize_url(raw_url)
    if norm.parse_failed:
        return {
            "scan_id": scan_id,
            "raw_url": raw_url,
            "status":  "failed",
            "verdict": "unknown",
            "reasons": norm.errors or ["URL could not be parsed."],
        }

    # ── Feature extraction ───────────────────────────────────────────────────
    features = extract_features(norm)

    # ── ML inference ─────────────────────────────────────────────────────────
    ml_result = model_service.predict(features)
    ml_score = ml_result.get("ml_score")

    # ── Typosquatting ─────────────────────────────────────────────────────────
    typo = analyze_typosquatting(norm.hostname, norm.registered_domain)

    # ── Fast-path CTI (no live lookups) ──────────────────────────────────────
    urlhaus_result: dict = {"hit": False}
    vt_result: dict = {"malicious": 0}
    dns_result: dict = {"resolved": True, "a_records": []}
    whois_result: dict = {"domain_age_days": None, "whois_missing": False}

    if include_live_cti:
        try:
            urlhaus_result, vt_result, dns_result, whois_result = await asyncio.gather(
                query_urlhaus(norm.normalized, norm.registered_domain),
                query_virustotal(norm.normalized),
                asyncio.get_event_loop().run_in_executor(None, query_dns, norm.registered_domain),
                asyncio.get_event_loop().run_in_executor(None, query_whois, norm.registered_domain),
            )
        except Exception as exc:
            logger.error("CTI gather error: %s", exc)

    # ── Risk scoring ──────────────────────────────────────────────────────────
    obfuscation = norm.has_url_encoding and norm.encoding_count >= 2

    score_result = scoring_service.compute_risk_score(
        ml_score=ml_score,
        urlhaus_hit=urlhaus_result.get("hit", False),
        urlhaus_malicious=urlhaus_result.get("threat") == "malware_download",
        virustotal_malicious=vt_result.get("malicious", 0),
        domain_age_days=whois_result.get("domain_age_days"),
        typosquatting_detected=typo.get("detected", False),
        has_obfuscation=obfuscation,
        is_ip_hostname=norm.is_ip_hostname,
        is_shortener=norm.is_shortener,
        suspicious_keyword_count=features.get("suspicious_keyword_count", 0),
        whois_missing=whois_result.get("whois_missing", False),
        dns_failed=not dns_result.get("resolved", True),
    )

    response_ms = int((time.monotonic() - t_start) * 1000)

    summary = {
        "urlhaus_hit":            urlhaus_result.get("hit", False),
        "virustotal_malicious":   vt_result.get("malicious", 0),
        "domain_age_days":        whois_result.get("domain_age_days"),
        "typosquatting_detected": typo.get("detected", False),
        "obfuscation_detected":   obfuscation,
    }

    # ── Persist scan ──────────────────────────────────────────────────────────
    try:
        scan = crud.create_scan(
            db=db,
            scan_id=scan_id,
            raw_url=raw_url,
            normalized_url=norm.normalized,
            decoded_url=norm.decoded,
            scheme=norm.scheme,
            hostname=norm.hostname,
            registered_domain=norm.registered_domain,
            path=norm.path,
            query=norm.query,
            ml_score=ml_score,
            ml_prediction=ml_result.get("ml_prediction"),
            cti_score=score_result["cti_component"],
            final_risk_score=score_result["final_risk_score"],
            verdict=score_result["verdict"],
            status="complete",
            response_time_ms=response_ms,
            reasons_json=json.dumps(score_result["reasons"]),
            features_json=json.dumps(features),
            summary_json=json.dumps(summary),
        )

        if include_live_cti:
            crud.upsert_enrichment(
                db=db,
                scan_id=scan_id,
                urlhaus_json=json.dumps(urlhaus_result),
                virustotal_json=json.dumps(vt_result),
                dns_json=json.dumps(dns_result),
                whois_json=json.dumps(whois_result),
                typosquatting_json=json.dumps(typo),
                obfuscation_json=json.dumps({"detected": obfuscation}),
            )

        # Auto-generate report
        enrichment_obj = scan.enrichment if include_live_cti else None
        report_data = generate_report(scan, enrichment_obj)
        crud.upsert_report(db=db, scan_id=scan_id, report_data=report_data)

    except Exception as exc:
        logger.error("DB persistence error: %s", exc)

    return {
        "scan_id":          scan_id,
        "raw_url":          raw_url,
        "normalized_url":   norm.normalized,
        "domain":           norm.hostname,
        "registered_domain": norm.registered_domain,
        "ml_score":         ml_score,
        "cti_score":        score_result["cti_component"],
        "final_risk_score": score_result["final_risk_score"],
        "verdict":          score_result["verdict"],
        "status":           "complete",
        "response_time_ms": response_ms,
        "reasons":          score_result["reasons"],
        "summary":          summary,
    }
