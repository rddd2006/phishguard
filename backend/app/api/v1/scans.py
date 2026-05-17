"""Scan endpoints."""

from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.app.db.database import get_db
from backend.app.db import crud
from backend.app.schemas.scan import ScanRequest, ScanResponse, ScanListItem
from backend.app.services.scan_service import run_scan

router = APIRouter()


@router.post("/scans", response_model=ScanResponse, status_code=200)
async def create_scan(
    body: ScanRequest,
    db: Session = Depends(get_db),
):
    result = await run_scan(
        db=db,
        raw_url=body.url,
        include_live_cti=body.include_live_cti,
    )
    if result.get("status") == "failed":
        raise HTTPException(status_code=400, detail=result.get("reasons", ["Scan failed."]))
    return result


@router.get("/scans", response_model=list[ScanListItem])
def list_scans(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    verdict: Optional[str] = Query(None),
    domain: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    scans = crud.list_scans(db, limit=limit, offset=offset, verdict=verdict, domain=domain)
    return [
        {
            "scan_id":          s.id,
            "raw_url":          s.raw_url,
            "registered_domain": s.registered_domain,
            "ml_score":         s.ml_score,
            "final_risk_score": s.final_risk_score,
            "verdict":          s.verdict,
            "status":           s.status,
            "created_at":       s.created_at,
        }
        for s in scans
    ]


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    scan = crud.get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    data = {
        "scan_id":          scan.id,
        "raw_url":          scan.raw_url,
        "normalized_url":   scan.normalized_url,
        "decoded_url":      scan.decoded_url,
        "domain":           scan.hostname,
        "registered_domain": scan.registered_domain,
        "ml_score":         scan.ml_score,
        "ml_prediction":    scan.ml_prediction,
        "cti_score":        scan.cti_score,
        "final_risk_score": scan.final_risk_score,
        "verdict":          scan.verdict,
        "status":           scan.status,
        "response_time_ms": scan.response_time_ms,
        "reasons":          json.loads(scan.reasons_json or "[]"),
        "features":         json.loads(scan.features_json or "{}"),
        "summary":          json.loads(scan.summary_json or "{}"),
        "created_at":       scan.created_at,
    }
    if scan.enrichment:
        e = scan.enrichment
        data["enrichment"] = {
            "urlhaus":       json.loads(e.urlhaus_json or "{}"),
            "virustotal":    json.loads(e.virustotal_json or "{}"),
            "dns":           json.loads(e.dns_json or "{}"),
            "whois":         json.loads(e.whois_json or "{}"),
            "typosquatting": json.loads(e.typosquatting_json or "{}"),
        }
    return data
