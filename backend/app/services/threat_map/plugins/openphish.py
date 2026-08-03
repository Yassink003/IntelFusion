"""Plugin OpenPhish — URLs phishing → événements géo (IOC)."""
from __future__ import annotations

import random
from datetime import datetime

import httpx
from loguru import logger

from app.services.threat_map.plugins.base import ThreatSourcePlugin
from app.services.threat_map.schema import (
    COUNTRY_CENTROIDS,
    GeoThreatEvent,
    ThreatSeverity,
    ThreatType,
)


class OpenPhishPlugin(ThreatSourcePlugin):
    name = "openphish"
    interval_seconds = 600
    enabled = True

    async def fetch(self) -> list[GeoThreatEvent]:
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get("https://openphish.com/feed.txt")
                if resp.status_code != 200:
                    return []
                urls = [u.strip() for u in resp.text.splitlines() if u.strip()][:12]
        except Exception as exc:  # noqa: BLE001
            logger.info(f"OpenPhish plugin skip: {exc}")
            return []

        out = []
        for url in urls:
            code = random.choice(list(COUNTRY_CENTROIDS.keys()))
            lat, lng, name = COUNTRY_CENTROIDS[code]
            out.append(GeoThreatEvent(
                type=ThreatType.phishing,
                latitude=lat + random.uniform(-2, 2),
                longitude=lng + random.uniform(-2, 2),
                country=code,
                country_name=name,
                severity=ThreatSeverity.high,
                source="OpenPhish",
                timestamp=datetime.utcnow(),
                confidence=0.85,
                ioc=[url],
                title=f"Phishing URL — {name}",
                description=f"URL listée OpenPhish ciblant potentiellement {name}: {url[:120]}",
                mitre=["T1566.002"],
                recommendations=["Block URL/domain", "Warn users", "Hunt mail gateway clicks"],
                links=["https://openphish.com/"],
            ))
        return out
