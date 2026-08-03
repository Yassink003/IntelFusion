"""
Enrichissement CTI : VirusTotal, OTX AlienVault, MISP + corrélation IOC.
Fonctionne avec clés API ; sinon mode démo déterministe pour la UI.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime

import httpx
from loguru import logger

from app.core.config import settings

IOC_PATTERNS = {
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.I),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "url": re.compile(r"https?://[^\s\"'<>]+", re.I),
}


def detect_ioc_type(value: str) -> str:
    v = value.strip()
    if IOC_PATTERNS["sha256"].fullmatch(v):
        return "sha256"
    if IOC_PATTERNS["sha1"].fullmatch(v):
        return "sha1"
    if IOC_PATTERNS["md5"].fullmatch(v):
        return "md5"
    if IOC_PATTERNS["ipv4"].fullmatch(v):
        return "ipv4"
    if IOC_PATTERNS["url"].fullmatch(v):
        return "url"
    if IOC_PATTERNS["domain"].fullmatch(v):
        return "domain"
    return "unknown"


def extract_iocs(text: str) -> list[dict]:
    found = []
    seen = set()
    for kind, pattern in IOC_PATTERNS.items():
        for m in pattern.findall(text):
            val = m if isinstance(m, str) else m
            if val in seen:
                continue
            seen.add(val)
            found.append({"value": val, "type": kind if kind != "url" else "url"})
    return found


def _demo_enrichment(ioc: str, ioc_type: str) -> dict:
    digest = hashlib.sha256(ioc.encode()).hexdigest()
    risk = int(digest[:2], 16) % 100
    severity = "critical" if risk > 85 else "high" if risk > 65 else "medium" if risk > 40 else "low"
    return {
        "source": "IntelFusion-Demo",
        "malicious": risk > 65,
        "score": risk,
        "severity": severity,
        "tags": ["demo", ioc_type, "correlated"],
        "stix_type": "indicator",
        "details": f"Enrichissement simulé (pas de clé API) — score {risk}/100.",
    }


def enrich_virustotal(ioc: str, ioc_type: str) -> dict | None:
    if not settings.VIRUSTOTAL_API_KEY:
        return None
    headers = {"x-apikey": settings.VIRUSTOTAL_API_KEY}
    if ioc_type in {"md5", "sha1", "sha256"}:
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    elif ioc_type == "ipv4":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif ioc_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    elif ioc_type == "url":
        import base64
        url_id = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    else:
        return None
    try:
        resp = httpx.get(url, headers=headers, timeout=20)
        if resp.status_code == 404:
            return {"source": "VirusTotal", "malicious": False, "score": 0, "details": "Non trouvé", "tags": ["vt"]}
        resp.raise_for_status()
        data = resp.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats") or data.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        score = min(100, malicious * 8 + suspicious * 3)
        return {
            "source": "VirusTotal",
            "malicious": malicious > 0,
            "score": score,
            "severity": "critical" if malicious >= 5 else "high" if malicious else "low",
            "tags": ["virustotal"] + list((data.get("tags") or [])[:5]),
            "stix_type": "indicator",
            "details": f"VT malicious={malicious} suspicious={suspicious}",
            "raw_stats": stats,
        }
    except httpx.HTTPError as exc:
        logger.warning(f"VirusTotal: {exc}")
        return None


def enrich_otx(ioc: str, ioc_type: str) -> dict | None:
    if not settings.OTX_API_KEY:
        return None
    section = {
        "ipv4": "IPv4",
        "domain": "domain",
        "md5": "file",
        "sha1": "file",
        "sha256": "file",
        "url": "url",
    }.get(ioc_type)
    if not section:
        return None
    headers = {"X-OTX-API-KEY": settings.OTX_API_KEY}
    url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{ioc}/general"
    try:
        resp = httpx.get(url, headers=headers, timeout=20)
        resp.raise_for_status()
        data = resp.json()
        pulse = int(data.get("pulse_info", {}).get("count", 0) or 0)
        return {
            "source": "OTX",
            "malicious": pulse > 0,
            "score": min(100, pulse * 12),
            "severity": "high" if pulse >= 3 else "medium" if pulse else "low",
            "tags": ["otx"] + [p.get("name", "")[:40] for p in (data.get("pulse_info", {}).get("pulses") or [])[:3]],
            "stix_type": "indicator",
            "details": f"OTX pulses={pulse}",
            "pulse_count": pulse,
        }
    except httpx.HTTPError as exc:
        logger.warning(f"OTX: {exc}")
        return None


def enrich_misp(ioc: str, ioc_type: str) -> dict | None:
    if not settings.MISP_URL or not settings.MISP_API_KEY:
        return None
    headers = {
        "Authorization": settings.MISP_API_KEY,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    body = {"returnFormat": "json", "value": ioc}
    try:
        resp = httpx.post(
            f"{settings.MISP_URL.rstrip('/')}/attributes/restSearch",
            headers=headers,
            json=body,
            timeout=20,
            verify=False,
        )
        resp.raise_for_status()
        attrs = resp.json().get("response", {}).get("Attribute", []) or []
        return {
            "source": "MISP",
            "malicious": len(attrs) > 0,
            "score": min(100, len(attrs) * 20),
            "severity": "high" if attrs else "low",
            "tags": ["misp"],
            "stix_type": "indicator",
            "details": f"MISP attributes={len(attrs)}",
            "matches": len(attrs),
        }
    except httpx.HTTPError as exc:
        logger.warning(f"MISP: {exc}")
        return None


def correlate_ioc(ioc: str) -> dict:
    ioc_type = detect_ioc_type(ioc)
    sources = []
    for fn in (enrich_virustotal, enrich_otx, enrich_misp):
        hit = fn(ioc, ioc_type)
        if hit:
            sources.append(hit)
    if not sources:
        sources.append(_demo_enrichment(ioc, ioc_type))
        # Ajoute 2 sources démo pour simuler multi-corrélation
        demo2 = _demo_enrichment(ioc + "|otx", ioc_type)
        demo2["source"] = "OTX-Demo"
        demo2["tags"] = ["otx-demo", ioc_type]
        sources.append(demo2)

    scores = [s.get("score", 0) for s in sources]
    avg = sum(scores) / max(1, len(scores))
    multi = sum(1 for s in sources if s.get("malicious"))
    risk_score = min(100, int(avg + multi * 8))
    severity = (
        "critical" if risk_score >= 80 else
        "high" if risk_score >= 60 else
        "medium" if risk_score >= 35 else
        "low"
    )
    stix_labels = sorted({t for s in sources for t in (s.get("tags") or []) if t})[:12]
    return {
        "ioc": ioc,
        "type": ioc_type,
        "risk_score": risk_score,
        "severity": severity,
        "sources": sources,
        "source_count": len(sources),
        "malicious_sources": multi,
        "stix": {
            "type": "indicator",
            "labels": stix_labels,
            "pattern": f"[{ioc_type}:value = '{ioc}']",
            "created": datetime.utcnow().isoformat() + "Z",
        },
        "recommendation": (
            "Bloquer l'IOC et ouvrir un ticket P1" if severity in {"critical", "high"}
            else "Surveiller et ajouter à la watchlist"
        ),
    }


def fetch_otx_pulses(limit: int = 10) -> list[dict]:
    """Collecte OTX pour le collecteur CTI."""
    if not settings.OTX_API_KEY:
        return []
    headers = {"X-OTX-API-KEY": settings.OTX_API_KEY}
    try:
        resp = httpx.get(
            "https://otx.alienvault.com/api/v1/pulses/subscribed",
            headers=headers,
            params={"limit": limit},
            timeout=20,
        )
        resp.raise_for_status()
        events = []
        for pulse in resp.json().get("results", [])[:limit]:
            events.append({
                "source": "OTX",
                "title": pulse.get("name") or "OTX Pulse",
                "description": (pulse.get("description") or "")[:2000],
                "severity": "high" if pulse.get("tlp") == "red" else "medium",
                "cve_id": None,
            })
        return events
    except httpx.HTTPError as exc:
        logger.warning(f"OTX pulses: {exc}")
        return []


def fetch_misp_events(limit: int = 10) -> list[dict]:
    if not settings.MISP_URL or not settings.MISP_API_KEY:
        return []
    headers = {
        "Authorization": settings.MISP_API_KEY,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    try:
        resp = httpx.post(
            f"{settings.MISP_URL.rstrip('/')}/events/restSearch",
            headers=headers,
            json={"returnFormat": "json", "limit": limit},
            timeout=20,
            verify=False,
        )
        resp.raise_for_status()
        events = []
        for ev in resp.json().get("response", [])[:limit]:
            e = ev.get("Event", ev)
            events.append({
                "source": "MISP",
                "title": e.get("info") or "MISP Event",
                "description": str(e.get("id")),
                "severity": "high" if str(e.get("threat_level_id")) in {"1", "2"} else "medium",
                "cve_id": None,
            })
        return events
    except httpx.HTTPError as exc:
        logger.warning(f"MISP events: {exc}")
        return []
