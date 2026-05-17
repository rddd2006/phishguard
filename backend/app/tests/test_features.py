"""Tests for feature extraction."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent.parent))

import pytest
from phishguard_core.features import extract_features, FEATURE_COLUMNS


def test_feature_keys_stable():
    feats = extract_features("https://example.com/login")
    assert set(feats.keys()) == set(FEATURE_COLUMNS)

def test_https_flag():
    f = extract_features("https://example.com")
    assert f["has_https"] == 1
    assert f["has_http"] == 0

def test_http_flag():
    f = extract_features("http://example.com")
    assert f["has_http"] == 1

def test_suspicious_keyword_login():
    f = extract_features("http://evil.com/login?verify=1")
    assert f["has_suspicious_keyword"] == 1
    assert f["suspicious_keyword_count"] >= 2

def test_ip_hostname():
    f = extract_features("http://192.168.1.1/verify")
    assert f["has_ip_hostname"] == 1

def test_url_length():
    url = "http://example.com/" + "a" * 100
    f = extract_features(url)
    assert f["url_length"] > 100

def test_brand_token_detected():
    f = extract_features("http://paypal-login.evil.com/verify")
    assert f["contains_brand_token"] == 1

def test_shortener():
    f = extract_features("http://bit.ly/abc123")
    assert f["has_shortener_domain"] == 1

def test_entropy_nonzero():
    f = extract_features("http://xrandomdomain123.com/path")
    assert f["entropy"] > 0

def test_no_crash_on_garbage():
    f = extract_features("not a url !!!")
    assert isinstance(f, dict)
    assert "url_length" in f
