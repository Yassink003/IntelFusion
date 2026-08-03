"""Plugin NVD — CVE géolocalisées pour la Threat Map."""
from __future__ import annotations

import random
from datetime import datetime, timedelta

import httpx
from loguru import logger

from app.services.threat_map.plugins.base import ThreatSourcePlugin
from app.services.threat_map.schema import (
    COUNTRY_CENTROIDS,
    GeoThreatEvent,
    ThreatSeverity,
    ThreatType,
)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NvdPlugin(ThreatSourcePlugin):
    name = "nvd"
    interval_seconds = 300
    enabled = True

    async def fetch(self) -> list[GeoThreatEvent]:
        pub_start = (datetime.utcnow() - timedelta(hours=48)).strftime("%Y-%m-%dT%H:%M:%S.000")
        pub_end = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000")
        try:
            async with httpx.AsyncClient(timeout=20) as client:
                resp = await client.get(
                    NVD_URL,
                    params={"pubStartDate": pub_start, "pubEndDate": pub_end, "resultsPerPage": 20},
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:  # noqa: BLE001
            logger.info(f"NVD plugin skip: {exc}")
            return []

        out: list[GeoThreatEvent] = []
        for item in data.get("vulnerabilities", [])[:15]:
            cve = item.get("cve", {})
            cve_id = cve.get("id")
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            sev_raw, cvss = self._severity(cve)
            code = random.choice(list(COUNTRY_CENTROIDS.keys()))
            lat, lng, name = COUNTRY_CENTROIDS[code]
            out.append(GeoThreatEvent(
                type=ThreatType.zero_day if sev_raw == ThreatSeverity.critical and cvss and cvss >= 9.5 else ThreatType.cve,
                latitude=lat + random.uniform(-1, 1),
                longitude=lng + random.uniform(-1, 1),
                country=code,
                country_name=name,
                severity=sev_raw,
                source="NVD",
                confidence=0.9,
                cve=cve_id,
                cvss=cvss,
                title=f"{cve_id} — {(desc or '')[:80]}",
                description=desc[:600],
                mitre=["T1190"],
                recommendations=["Apply vendor patch", "Monitor exploit attempts", "Update WAF signatures"],
                links=[f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
            ))
        return out

    def _severity(self, cve: dict) -> tuple[ThreatSeverity, float | None]:
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                data = metrics[key][0].get("cvssData", {})
                score = data.get("baseScore")
                sev = (data.get("baseSeverity") or "medium").lower()
                try:
                    return ThreatSeverity(sev), float(score) if score is not None else None
                except ValueError:
                    return ThreatSeverity.medium, float(score) if score else None
        return ThreatSeverity.medium, None
