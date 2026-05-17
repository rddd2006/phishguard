"""Pydantic schemas for scan requests and responses."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, HttpUrl, field_validator


class ScanRequest(BaseModel):
    url: str
    include_live_cti: bool = True
    force_refresh: bool = False

    @field_validator("url")
    @classmethod
    def url_not_empty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("URL must not be empty.")
        return v


class ScanSummary(BaseModel):
    urlhaus_hit: bool = False
    virustotal_malicious: int = 0
    domain_age_days: Optional[int] = None
    typosquatting_detected: bool = False
    obfuscation_detected: bool = False


class ScanResponse(BaseModel):
    scan_id: str
    raw_url: str
    normalized_url: Optional[str] = None
    domain: Optional[str] = None
    registered_domain: Optional[str] = None
    ml_score: Optional[float] = None
    cti_score: Optional[int] = None
    final_risk_score: Optional[int] = None
    verdict: Optional[str] = None
    status: str = "pending"
    response_time_ms: Optional[int] = None
    reasons: list[str] = []
    summary: Optional[ScanSummary] = None
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class ScanListItem(BaseModel):
    scan_id: str
    raw_url: str
    registered_domain: Optional[str] = None
    ml_score: Optional[float] = None
    final_risk_score: Optional[int] = None
    verdict: Optional[str] = None
    status: str
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}
