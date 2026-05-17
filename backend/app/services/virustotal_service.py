"""VirusTotal v3 API integration."""

from __future__ import annotations

import base64
import logging

import httpx

from backend.app.config import settings

logger = logging.getLogger("phishguard.virustotal")

VT_BASE = "https://www.virustotal.com/api/v3"
TIMEOUT = 10.0


def _vt_url_id(url: str) -> str:
    """Base64-url encode a URL for use as a VT URL ID (no padding)."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


async def query_virustotal(url: str) -> dict:
    """
    Query VirusTotal for URL analysis.

    API key is read from environment. Never sent to frontend.
    Returns disabled result if key is missing.
    """
    if not settings.VIRUSTOTAL_ENABLED:
        return {"provider": "virustotal", "enabled": False}

    if not settings.VIRUSTOTAL_API_KEY:
        return {
            "provider": "virustotal",
            "enabled": True,
            "status": "missing_api_key",
            "malicious": None,
            "suspicious": None,
            "harmless": None,
        }

    headers = {"x-apikey": settings.VIRUSTOTAL_API_KEY}
    url_id = _vt_url_id(url)

    async with httpx.AsyncClient(timeout=TIMEOUT, headers=headers) as client:
        try:
            resp = await client.get(f"{VT_BASE}/urls/{url_id}")
            if resp.status_code == 404:
                # Submit URL for analysis
                sub = await client.post(f"{VT_BASE}/urls", data={"url": url})
                return {"provider": "virustotal", "enabled": True,
                        "status": "submitted", "malicious": 0}

            resp.raise_for_status()
            data = resp.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {
                "provider":   "virustotal",
                "enabled":    True,
                "status":     "ok",
                "malicious":  stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless":   stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            }
        except httpx.TimeoutException:
            logger.warning("VirusTotal timed out for %s", url)
            return {"provider": "virustotal", "enabled": True, "status": "timeout"}
        except Exception as exc:
            logger.error("VirusTotal error: %s", exc)
            return {"provider": "virustotal", "enabled": True,
                    "status": "error", "error": str(exc)}
