"""DNS analysis service using dnspython."""

from __future__ import annotations

import logging
from typing import Optional

logger = logging.getLogger("phishguard.dns")

try:
    import dns.resolver
    import dns.exception
    _DNS_AVAILABLE = True
except ImportError:
    _DNS_AVAILABLE = False
    logger.warning("dnspython not installed; DNS analysis disabled.")

TIMEOUT = 2.0


def query_dns(domain: str) -> dict:
    """Perform passive DNS lookups. Returns structured result dict."""
    result: dict = {
        "domain": domain,
        "resolved": False,
        "a_records": [],
        "aaaa_records": [],
        "mx_records": [],
        "ns_records": [],
        "txt_records": [],
        "errors": [],
    }

    if not _DNS_AVAILABLE:
        result["errors"].append("dnspython not installed")
        return result

    resolver = dns.resolver.Resolver()
    resolver.lifetime = TIMEOUT

    for rtype, key in [("A", "a_records"), ("AAAA", "aaaa_records"),
                       ("MX", "mx_records"), ("NS", "ns_records")]:
        try:
            answers = resolver.resolve(domain, rtype, raise_on_no_answer=False)
            records = []
            for rdata in answers:
                if rtype == "MX":
                    records.append(str(rdata.exchange))
                elif rtype == "NS":
                    records.append(str(rdata.target))
                else:
                    records.append(str(rdata.address))
            result[key] = records
            if key == "a_records" and records:
                result["resolved"] = True
        except dns.exception.DNSException as exc:
            result["errors"].append(f"{rtype}: {type(exc).__name__}")
        except Exception as exc:
            result["errors"].append(f"{rtype}: {exc}")

    return result
