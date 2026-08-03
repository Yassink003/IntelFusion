"""Étape 2 — Enrichissement CTI complémentaire (best-effort, non bloquant)."""
from __future__ import annotations

from typing import Any

import httpx
from loguru import logger

from app.core.config import settings


def check_urlhaus(urls: list[str]) -> dict[str, Any]:
    """URLHaus — désactivé par défaut (latence réseau) ; activer via ENABLE_URLHAUS=1."""
    import os
    if os.getenv("ENABLE_URLHAUS", "").lower() not in {"1", "true", "yes"}:
        return {"source": "URLHaus", "hits": [], "listed": False, "status": "disabled", "checked": 0}
    hits = []
    for url in (urls or [])[:1]:
        try:
            with httpx.Client(timeout=httpx.Timeout(3.0, connect=2.0)) as client:
                resp = client.post(
                    "https://urlhaus-api.abuse.ch/v1/url/",
                    data={"url": url},
                )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("query_status") == "ok" and data.get("url_status") in {"online", "offline"}:
                    hits.append({"url": url, "status": data.get("url_status"), "threat": data.get("threat")})
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"URLHaus skip: {exc}")
            break
    return {"source": "URLHaus", "hits": hits, "listed": bool(hits), "checked": len(urls or [])}


def check_phishtank(urls: list[str]) -> dict[str, Any]:
    """PhishTank — nécessite clé ; sinon not_configured."""
    key = getattr(settings, "PHISHTANK_API_KEY", None) or ""
    if not key:
        return {"source": "PhishTank", "listed": False, "hits": [], "status": "not_configured"}
    hits = []
    for url in (urls or [])[:2]:
        try:
            resp = httpx.post(
                "https://checkurl.phishtank.com/checkurl/",
                data={"url": url, "format": "json", "app_key": key},
                timeout=8,
            )
            if resp.status_code == 200:
                results = (resp.json().get("results") or {})
                if results.get("in_database") and results.get("valid"):
                    hits.append(url)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"PhishTank skip: {exc}")
    return {"source": "PhishTank", "listed": bool(hits), "hits": hits, "status": "ok"}


def check_google_safe_browsing(urls: list[str]) -> dict[str, Any]:
    key = getattr(settings, "GOOGLE_SAFE_BROWSING_API_KEY", None) or ""
    if not key:
        return {"source": "GoogleSafeBrowsing", "listed": False, "hits": [], "status": "not_configured"}
    try:
        body = {
            "client": {"clientId": "intelfusion", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in (urls or [])[:5]],
            },
        }
        resp = httpx.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
            json=body,
            timeout=8,
        )
        matches = []
        if resp.status_code == 200:
            matches = resp.json().get("matches") or []
        return {
            "source": "GoogleSafeBrowsing",
            "listed": bool(matches),
            "hits": matches,
            "status": "ok",
        }
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"GSB skip: {exc}")
        return {"source": "GoogleSafeBrowsing", "listed": False, "hits": [], "status": "error"}


def check_abuseipdb(ips: list[str]) -> dict[str, Any]:
    key = getattr(settings, "ABUSEIPDB_API_KEY", None) or ""
    if not key or not ips:
        return {"source": "AbuseIPDB", "listed": False, "hits": [], "status": "not_configured" if not key else "no_ip"}
    hits = []
    for ip in ips[:3]:
        try:
            resp = httpx.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": key, "Accept": "application/json"},
                timeout=8,
            )
            if resp.status_code == 200:
                data = (resp.json().get("data") or {})
                score = data.get("abuseConfidenceScore") or 0
                if score >= 50:
                    hits.append({"ip": ip, "score": score})
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"AbuseIPDB skip: {exc}")
    return {"source": "AbuseIPDB", "listed": bool(hits), "hits": hits, "status": "ok"}


def run_extra_enrichment(urls: list[str], ips: list[str]) -> dict[str, Any]:
    """Agrège les sources CTI additionnelles sans faire échouer le pipeline."""
    return {
        "urlhaus": check_urlhaus(urls),
        "phishtank": check_phishtank(urls),
        "google_safe_browsing": check_google_safe_browsing(urls),
        "abuseipdb": check_abuseipdb(ips),
    }
