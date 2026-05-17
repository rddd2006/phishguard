"""SQLAlchemy ORM models for PhishGuard."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from backend.app.db.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


class Scan(Base):
    __tablename__ = "scans"

    id               = Column(String, primary_key=True, default=_uuid)
    created_at       = Column(DateTime(timezone=True), default=_now)
    updated_at       = Column(DateTime(timezone=True), default=_now, onupdate=_now)

    raw_url          = Column(Text, nullable=False)
    normalized_url   = Column(Text)
    decoded_url      = Column(Text)
    scheme           = Column(String(16))
    hostname         = Column(String(255))
    registered_domain = Column(String(255))
    path             = Column(Text)
    query            = Column(Text)

    ml_score         = Column(Float)
    ml_prediction    = Column(String(32))
    cti_score        = Column(Integer)
    final_risk_score = Column(Integer)
    verdict          = Column(String(32))
    status           = Column(String(32), default="pending")
    response_time_ms = Column(Integer)

    reasons_json     = Column(Text)   # JSON array
    features_json    = Column(Text)   # JSON object
    summary_json     = Column(Text)   # JSON object

    enrichment = relationship("Enrichment", back_populates="scan", uselist=False)
    report     = relationship("Report",     back_populates="scan", uselist=False)


class Enrichment(Base):
    __tablename__ = "enrichments"

    id               = Column(String, primary_key=True, default=_uuid)
    scan_id          = Column(String, ForeignKey("scans.id"), nullable=False)
    created_at       = Column(DateTime(timezone=True), default=_now)

    urlhaus_json         = Column(Text)
    virustotal_json      = Column(Text)
    dns_json             = Column(Text)
    whois_json           = Column(Text)
    typosquatting_json   = Column(Text)
    obfuscation_json     = Column(Text)

    scan = relationship("Scan", back_populates="enrichment")


class Report(Base):
    __tablename__ = "reports"

    id          = Column(String, primary_key=True, default=_uuid)
    scan_id     = Column(String, ForeignKey("scans.id"), nullable=False)
    created_at  = Column(DateTime(timezone=True), default=_now)
    report_json = Column(Text)

    scan = relationship("Scan", back_populates="report")


class CacheEntry(Base):
    __tablename__ = "cache_entries"

    id            = Column(String, primary_key=True, default=_uuid)
    cache_key     = Column(String(512), unique=True, nullable=False, index=True)
    provider      = Column(String(64))
    created_at    = Column(DateTime(timezone=True), default=_now)
    expires_at    = Column(DateTime(timezone=True))
    response_json = Column(Text)
