"""
Collecteur CTI : agrege des flux de threat intelligence (CVE/NVD, MISP,
VirusTotal, OTX AlienVault...).
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta

import httpx
from loguru import logger

from app.core.config import settings

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

GEO_NODES = [
    {"label": "Paris", "country": "FR", "lat": 48.8566, "lng": 2.3522, "x": 48, "y": 28},
    {"label": "New York", "country": "US", "lat": 40.7128, "lng": -74.006, "x": 24, "y": 32},
    {"label": "Londres", "country": "GB", "lat": 51.5074, "lng": -0.1278, "x": 46, "y": 26},
    {"label": "Francfort", "country": "DE", "lat": 50.1109, "lng": 8.6821, "x": 50, "y": 27},
    {"label": "Singapour", "country": "SG", "lat": 1.3521, "lng": 103.8198, "x": 76, "y": 58},
    {"label": "Tokyo", "country": "JP", "lat": 35.6762, "lng": 139.6503, "x": 86, "y": 34},
    {"label": "Sydney", "country": "AU", "lat": -33.8688, "lng": 151.2093, "x": 88, "y": 72},
    {"label": "Toronto", "country": "CA", "lat": 43.6532, "lng": -79.3832, "x": 26, "y": 30},
    {    "label": "São Paulo", "country": "BR", "lat": -23.5505, "lng": -46.6333, "x": 32, "y": 68},    {"label": "Casablanca", "country": "MA", "lat": 33.5731, "lng": -7.5898, "x": 44, "y": 40},
]


def _attach_geo(event: dict) -> dict:
    node = random.choice(GEO_NODES)
    event["country_origin"] = node["country"]
    event["latitude"] = node["lat"]
    event["longitude"] = node["lng"]
    return event


def fetch_nvd(hours_back: int = 168) -> list[dict]:
    """Recupere les CVE publiees recemment depuis l'API NVD (gratuite)."""
    pub_start = (datetime.utcnow() - timedelta(hours=hours_back)).strftime("%Y-%m-%dT%H:%M:%S.000")
    pub_end = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000")
    params = {
        "pubStartDate": pub_start,
        "pubEndDate": pub_end,
        "resultsPerPage": 40,
    }
    try:
        resp = httpx.get(NVD_API_URL, params=params, timeout=25)
        resp.raise_for_status()
        data = resp.json()
        events = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            descriptions = cve.get("descriptions", [])
            desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "")
            cve_id = cve.get("id")
            events.append(_attach_geo({
                "source": "NVD",
                "cve_id": cve_id,
                "title": f"{cve_id} — {desc[:90]}…" if len(desc) > 90 else f"{cve_id} — {desc}",
                "description": desc,
                "severity": _extract_severity(cve),
            }))
        return events
    except httpx.HTTPError as exc:
        logger.warning(f"Echec recuperation NVD: {exc}")
        return []


def demo_events() -> list[dict]:
    """Jeu de donnees de demonstration si NVD est inaccessible."""
    samples = [
        ("CVE-2026-44102", "critical", "RCE non authentifiée dans un reverse-proxy populaire"),
        ("CVE-2026-33891", "high", "Injection SQL dans un CMS e-commerce largement déployé"),
        ("CVE-2026-22014", "high", "Élévation de privilèges via un driver Windows"),
        ("CVE-2026-11955", "medium", "XSS stocké dans un portail SSO d'entreprise"),
        ("CVE-2026-09812", "critical", "Désérialisation dangereuse dans une lib Java"),
        ("CVE-2026-55120", "medium", "Fuite d'informations via headers de cache CDN"),
        ("CVE-2026-77401", "low", "Fuite de version via bannière SMTP"),
        ("CVE-2026-88233", "high", "Bypass MFA dans une solution Identity Provider"),
    ]
    events = []
    for i, (cve_id, severity, title) in enumerate(samples):
        events.append(_attach_geo({
            "source": random.choice(["NVD", "MISP", "OTX"]),
            "cve_id": cve_id,
            "title": f"{cve_id} — {title}",
            "description": f"{title}. Indicateurs corrélés par IntelFusion CTI. Correction vendor attendue.",
            "severity": severity,
            "collected_at": datetime.utcnow() - timedelta(hours=i * 3),
        }))
    return events


def _extract_severity(cve: dict) -> str:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in metrics and metrics[key]:
            return metrics[key][0]["cvssData"].get("baseSeverity", "unknown").lower()
    return "unknown"


def fetch_misp() -> list[dict]:
    from app.services.enrichment import fetch_misp_events
    return [_attach_geo({**e, "stix_labels": "indicator,threat-report", "asset": "enterprise"}) for e in fetch_misp_events()]


def fetch_otx() -> list[dict]:
    from app.services.enrichment import fetch_otx_pulses
    return [_attach_geo({**e, "stix_labels": "indicator,malware", "asset": "network"}) for e in fetch_otx_pulses()]


def collect_all() -> list[dict]:
    events = []
    events.extend(fetch_nvd())
    events.extend(fetch_misp())
    events.extend(fetch_otx())
    # Tag NVD with STIX
    for e in events:
        e.setdefault("stix_labels", "vulnerability,indicator")
        e.setdefault("asset", "infrastructure")
    if not events:
        logger.info("Aucune source CTI joignable â€” chargement des Ã©vÃ©nements de dÃ©mo.")
        events = demo_events()
        for e in events:
            e.setdefault("stix_labels", "vulnerability,indicator")
            e.setdefault("asset", "infrastructure")
    return events
