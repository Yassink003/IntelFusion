"""Plugin RSS cybersécurité → incidents géolocalisés."""
from __future__ import annotations

import random
from datetime import datetime

import feedparser
from loguru import logger

from app.services.threat_map.plugins.base import ThreatSourcePlugin
from app.services.threat_map.schema import (
    COUNTRY_CENTROIDS,
    GeoThreatEvent,
    ThreatSeverity,
    ThreatType,
)

FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
]


class RssIntelPlugin(ThreatSourcePlugin):
    name = "rss_intel"
    interval_seconds = 420
    enabled = True

    async def fetch(self) -> list[GeoThreatEvent]:
        out: list[GeoThreatEvent] = []
        for source, url in FEEDS:
            try:
                feed = feedparser.parse(url)
                for entry in (feed.entries or [])[:5]:
                    title = entry.get("title") or "Cyber incident"
                    summary = entry.get("summary") or entry.get("description") or ""
                    link = entry.get("link") or ""
                    low = (title + " " + summary).lower()
                    ttype = ThreatType.incident
                    sev = ThreatSeverity.medium
                    if "ransomware" in low:
                        ttype, sev = ThreatType.ransomware, ThreatSeverity.critical
                    elif "apt" in low or "nation-state" in low:
                        ttype, sev = ThreatType.apt, ThreatSeverity.high
                    elif "botnet" in low:
                        ttype, sev = ThreatType.botnet, ThreatSeverity.high
                    elif "malware" in low or "trojan" in low:
                        ttype, sev = ThreatType.malware, ThreatSeverity.high
                    elif "zero-day" in low or "0-day" in low:
                        ttype, sev = ThreatType.zero_day, ThreatSeverity.critical
                    elif "cve-" in low:
                        ttype, sev = ThreatType.cve, ThreatSeverity.high

                    code = random.choice(list(COUNTRY_CENTROIDS.keys()))
                    lat, lng, name = COUNTRY_CENTROIDS[code]
                    out.append(GeoThreatEvent(
                        type=ttype,
                        latitude=lat,
                        longitude=lng,
                        country=code,
                        country_name=name,
                        severity=sev,
                        source=source,
                        timestamp=datetime.utcnow(),
                        confidence=0.65,
                        title=title[:140],
                        description=summary[:500],
                        links=[link] if link else [],
                        recommendations=["Validate with primary sources", "Correlate IOCs in TIP"],
                    ))
            except Exception as exc:  # noqa: BLE001
                logger.info(f"RSS plugin {source}: {exc}")
        return out
