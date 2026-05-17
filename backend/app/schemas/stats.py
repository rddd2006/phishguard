from pydantic import BaseModel
from typing import Optional


class RiskBucket(BaseModel):
    name: str
    value: int


class TimelinePoint(BaseModel):
    date: str
    count: int


class TopDomain(BaseModel):
    domain: str
    count: int


class StatsResponse(BaseModel):
    total_scans: int
    benign_count: int
    suspicious_count: int
    malicious_count: int
    average_response_time_ms: int
    risk_distribution: list[RiskBucket]
    scans_over_time: list[TimelinePoint]
    top_flagged_domains: list[TopDomain]
