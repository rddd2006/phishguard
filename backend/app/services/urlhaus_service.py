"""URLhaus threat intelligence integration."""

from __future__ import annotations

import logging
from typing import Optional

import httpx

from backend.app.config import settings

logger = logging.getLogger("phishguard.urlhaus")

URLHAUS_URL_ENDPOINT  = "https://urlhaus-api.abuse.ch/v1/url/"
URLHAUS_HOST_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/host/"
TIMEOUT = 5.0


async def query_urlhaus(url: str, domain: str) -> dict:
    """
    Query URLhaus by URL and host.

    Returns a normalized result dict. Never raises — returns error info instead.
    """
    if not settings.URLHAUS_ENABLED:
        return {"provider": "urlhaus", "enabled": False}

    result: dict = {"provider": "urlhaus", "enabled": True, "status": "ok", "hit": False}
    headers = {}
    if settings.URLHAUS_AUTH_KEY:
        headers["Auth-Key"] = settings.URLHAUS_AUTH_KEY
    else:
        result["status"] = "missing_api_key"
        result["error"] = "URLhaus Auth-Key not configured"
        return result

    async with httpx.AsyncClient(timeout=TIMEOUT, headers=headers) as client:
        # Query by URL
        try:
            resp = await client.post(URLHAUS_URL_ENDPOINT, data={"url": url})
            if resp.status_code == 401:
                result["status"] = "auth_error"
                result["error"] = "URLhaus rejected the configured Auth-Key"
                return result
            data = resp.json()
            if data.get("query_status") == "is_listed":
                result["hit"] = True
                result["threat"] = data.get("threat", "unknown")
                result["tags"] = data.get("tags") or []
                result["reference"] = data.get("urlhaus_reference", "")
                return result
        except httpx.TimeoutException:
            logger.warning("URLhaus URL query timed out for %s", url)
            result["status"] = "timeout"
            return result
        except Exception as exc:
            logger.error("URLhaus URL error: %s", exc)
            result["status"] = "error"
            result["error"] = str(exc)
            return result

        # Query by host if URL wasn't listed
        try:
            resp = await client.post(URLHAUS_HOST_ENDPOINT, data={"host": domain})
            if resp.status_code == 401:
                result["status"] = "auth_error"
                result["error"] = "URLhaus rejected the configured Auth-Key"
                return result
            data = resp.json()
            if data.get("query_status") == "is_listed":
                result["hit"] = True
                result["threat"] = "host_listed"
                result["tags"] = []
                result["reference"] = data.get("urlhaus_reference", "")
        except Exception:
            pass  # host query failure is non-fatal

    return result
