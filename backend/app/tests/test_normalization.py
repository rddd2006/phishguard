"""Tests for URL normalization."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent.parent))

import pytest
from phishguard_core.normalization import normalize_url


def test_basic_url():
    r = normalize_url("https://www.example.com/path?q=1")
    assert r.scheme == "https"
    assert "example.com" in r.hostname
    assert not r.parse_failed

def test_adds_scheme():
    r = normalize_url("example.com/login")
    assert r.scheme == "https"

def test_percent_encoding_detected():
    r = normalize_url("http://example.com/%6c%6f%67%69%6e")
    assert r.has_url_encoding
    assert r.encoding_count >= 1

def test_at_symbol_detected():
    r = normalize_url("http://user@evil.com/")
    assert r.has_at_symbol

def test_ip_hostname():
    r = normalize_url("http://192.168.1.1/account")
    assert r.is_ip_hostname

def test_punycode():
    r = normalize_url("http://xn--pple-43d.com/")
    assert r.has_punycode

def test_url_shortener():
    r = normalize_url("http://bit.ly/3xPhish")
    assert r.is_shortener

def test_invalid_url_does_not_crash():
    r = normalize_url("")
    assert r.parse_failed

def test_nested_url_in_query():
    r = normalize_url("http://evil.com/redirect?next=http://paypal.com")
    assert r.nested_url_in_query

def test_double_slash_redirect():
    r = normalize_url("http://evil.com//redirect")
    assert r.has_double_slash_redirect
