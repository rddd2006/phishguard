"""CRUD helpers for PhishGuard database operations."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from backend.app.db.models import CacheEntry, Enrichment, Report, Scan


# ─── Scans ────────────────────────────────────────────────────────────────────

def create_scan(db: Session, scan_id: str, raw_url: str, **kwargs) -> Scan:
    scan = Scan(id=scan_id, raw_url=raw_url, **kwargs)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def get_scan(db: Session, scan_id: str) -> Optional[Scan]:
    return db.query(Scan).filter(Scan.id == scan_id).first()


def update_scan(db: Session, scan: Scan, **kwargs) -> Scan:
    for key, value in kwargs.items():
        setattr(scan, key, value)
    scan.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(scan)
    return scan


def list_scans(
    db: Session,
    limit: int = 50,
    offset: int = 0,
    verdict: Optional[str] = None,
    domain: Optional[str] = None,
) -> list[Scan]:
    q = db.query(Scan)
    if verdict:
        q = q.filter(Scan.verdict == verdict)
    if domain:
        q = q.filter(Scan.registered_domain.ilike(f"%{domain}%"))
    return q.order_by(Scan.created_at.desc()).offset(offset).limit(limit).all()


def count_scans(db: Session) -> dict:
    from sqlalchemy import func
    total = db.query(func.count(Scan.id)).scalar() or 0
    benign     = db.query(func.count(Scan.id)).filter(Scan.verdict == "benign").scalar() or 0
    suspicious = db.query(func.count(Scan.id)).filter(Scan.verdict == "suspicious").scalar() or 0
    malicious  = db.query(func.count(Scan.id)).filter(Scan.verdict == "malicious").scalar() or 0
    avg_rt = db.query(func.avg(Scan.response_time_ms)).scalar() or 0
    return {
        "total": total,
        "benign": benign,
        "suspicious": suspicious,
        "malicious": malicious,
        "avg_response_time_ms": round(avg_rt),
    }


# ─── Enrichments ──────────────────────────────────────────────────────────────

def upsert_enrichment(db: Session, scan_id: str, **kwargs) -> Enrichment:
    enrich = db.query(Enrichment).filter(Enrichment.scan_id == scan_id).first()
    if enrich:
        for k, v in kwargs.items():
            setattr(enrich, k, v)
    else:
        enrich = Enrichment(scan_id=scan_id, **kwargs)
        db.add(enrich)
    db.commit()
    db.refresh(enrich)
    return enrich


# ─── Reports ──────────────────────────────────────────────────────────────────

def upsert_report(db: Session, scan_id: str, report_data: dict) -> Report:
    report = db.query(Report).filter(Report.scan_id == scan_id).first()
    json_str = json.dumps(report_data)
    if report:
        report.report_json = json_str
    else:
        report = Report(scan_id=scan_id, report_json=json_str)
        db.add(report)
    db.commit()
    db.refresh(report)
    return report


def get_report(db: Session, scan_id: str) -> Optional[Report]:
    return db.query(Report).filter(Report.scan_id == scan_id).first()


# ─── Cache ────────────────────────────────────────────────────────────────────

def get_cache(db: Session, key: str) -> Optional[str]:
    now = datetime.now(timezone.utc)
    entry = db.query(CacheEntry).filter(
        CacheEntry.cache_key == key,
        CacheEntry.expires_at > now,
    ).first()
    return entry.response_json if entry else None


def set_cache(db: Session, key: str, provider: str, data: str, expires_at: datetime) -> None:
    entry = db.query(CacheEntry).filter(CacheEntry.cache_key == key).first()
    if entry:
        entry.response_json = data
        entry.expires_at = expires_at
        entry.created_at = datetime.now(timezone.utc)
    else:
        entry = CacheEntry(cache_key=key, provider=provider,
                           response_json=data, expires_at=expires_at)
        db.add(entry)
    db.commit()
