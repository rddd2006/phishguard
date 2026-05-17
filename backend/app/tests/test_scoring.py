"""Tests for risk scoring engine."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent.parent))

import pytest
from backend.app.services.scoring_service import compute_risk_score


def test_benign_score():
    r = compute_risk_score(ml_score=0.05)
    assert r["verdict"] == "benign"
    assert r["final_risk_score"] < 40

def test_malicious_urlhaus():
    r = compute_risk_score(ml_score=0.9, urlhaus_hit=True, urlhaus_malicious=True)
    assert r["verdict"] == "malicious"
    assert r["final_risk_score"] >= 85

def test_suspicious_range():
    r = compute_risk_score(ml_score=0.55)
    assert r["final_risk_score"] >= 0

def test_virustotal_boost():
    r = compute_risk_score(ml_score=0.5, virustotal_malicious=6)
    assert r["verdict"] == "malicious"

def test_new_domain_boost():
    r = compute_risk_score(ml_score=0.4, domain_age_days=3)
    assert r["cti_component"] >= 15

def test_typosquatting_boost():
    r = compute_risk_score(ml_score=0.3, typosquatting_detected=True)
    assert r["cti_component"] >= 15

def test_score_clamped_at_100():
    r = compute_risk_score(
        ml_score=1.0, urlhaus_hit=True, urlhaus_malicious=True,
        virustotal_malicious=10, domain_age_days=1,
        typosquatting_detected=True,
    )
    assert r["final_risk_score"] <= 100

def test_reasons_present():
    r = compute_risk_score(ml_score=0.9, urlhaus_hit=True)
    assert len(r["reasons"]) > 0
