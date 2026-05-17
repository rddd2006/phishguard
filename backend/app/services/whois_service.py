"""WHOIS analysis service."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger("phishguard.whois")

try:
    import whois as python_whois
    _WHOIS_AVAILABLE = True
except ImportError:
    _WHOIS_AVAILABLE = False
    logger.warning("python-whois not installed; WHOIS analysis disabled.")


def _to_date(value) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, list):
        value = value[0]
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value))
    except Exception:
        return None


def _age_days(creation: Optional[datetime]) -> Optional[int]:
    if creation is None:
        return None
    now = datetime.now(timezone.utc)
    if creation.tzinfo is None:
        creation = creation.replace(tzinfo=timezone.utc)
    delta = now - creation
    return max(delta.days, 0)


def query_whois(domain: str) -> dict:
    """Query WHOIS for domain registration info."""
    result: dict = {
        "domain": domain,
        "registrar": None,
        "creation_date": None,
        "expiration_date": None,
        "domain_age_days": None,
        "is_new_domain": False,
        "whois_missing": True,
        "name_servers": [],
        "country": None,
        "errors": [],
    }

    if not _WHOIS_AVAILABLE:
        result["errors"].append("python-whois not installed")
        return result

    try:
        w = python_whois.whois(domain)
        if not w or not w.domain_name:
            return result

        creation = _to_date(w.creation_date)
        expiration = _to_date(w.expiration_date)
        age = _age_days(creation)

        result.update({
            "registrar":      str(w.registrar) if w.registrar else None,
            "creation_date":  creation.date().isoformat() if creation else None,
            "expiration_date": expiration.date().isoformat() if expiration else None,
            "domain_age_days": age,
            "is_new_domain":  (age is not None and age < 30),
            "whois_missing":  False,
            "name_servers":   (w.name_servers or [])[:4],
            "country":        w.country if hasattr(w, "country") else None,
        })
    except Exception as exc:
        logger.warning("WHOIS error for %s: %s", domain, exc)
        result["errors"].append(str(exc))

    return result
