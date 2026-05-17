"""Tests for typosquatting detection."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent.parent))

import pytest
from phishguard_core.typo import detect_typosquatting

BRANDS = [
    {"brand": "PayPal", "domain": "paypal.com"},
    {"brand": "Microsoft", "domain": "microsoft.com"},
    {"brand": "Google", "domain": "google.com"},
]


def test_exact_brand_not_flagged():
    r = detect_typosquatting("paypal.com", "paypal.com", brands=BRANDS)
    assert not r.detected

def test_character_substitution():
    r = detect_typosquatting("paypa1.com", "paypa1.com", brands=BRANDS)
    assert r.detected
    assert r.matched_brand == "PayPal"

def test_brand_in_domain():
    r = detect_typosquatting("paypal-login.evil.com", "paypal-login.evil.com", brands=BRANDS)
    assert r.detected

def test_benign_domain_not_flagged():
    r = detect_typosquatting("wikipedia.org", "wikipedia.org", brands=BRANDS)
    assert not r.detected

def test_microsoft_typo():
    r = detect_typosquatting("micros0ft.com", "micros0ft.com", brands=BRANDS)
    assert r.detected
    assert "Microsoft" in r.matched_brand
