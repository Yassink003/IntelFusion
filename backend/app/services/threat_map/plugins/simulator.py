"""Plugin simulateur — maintient la carte vivante (Cyber Command Center)."""
from __future__ import annotations

import random
from datetime import datetime, timedelta

from app.services.threat_map.plugins.base import ThreatSourcePlugin
from app.services.threat_map.schema import (
    COUNTRY_CENTROIDS,
    GeoThreatEvent,
    ThreatSeverity,
    ThreatType,
)

CAMPAIGNS = [
    "LockBit 4.0", "BlackCat/ALPHV", "Cl0p", "Akira", "Play Ransomware",
    "APT29 CozyBear", "APT41", "Lazarus", "Sandworm", "FIN7",
    "Emotet Resurgence", "QakBot", "RedLine Stealer", "LummaC2",
]

ATTACK_TECH = [
    ["T1566", "T1059", "T1486"],
    ["T1190", "T1055", "T1071"],
    ["T1133", "T1021", "T1003"],
    ["T1566.002", "T1204", "T1041"],
]

TITLES = {
    ThreatType.cve: "Critical vulnerability actively exploited",
    ThreatType.zero_day: "Suspected zero-day in the wild",
    ThreatType.ransomware: "Ransomware campaign detected",
    ThreatType.apt: "APT activity cluster",
    ThreatType.malware: "Malware distribution wave",
    ThreatType.botnet: "Botnet C2 beaconing",
    ThreatType.phishing: "Phishing infrastructure online",
    ThreatType.campaign: "Coordinated threat campaign",
    ThreatType.incident: "Major cyber incident reported",
    ThreatType.ioc: "Malicious IOC geolocated",
}


class SimulatorPlugin(ThreatSourcePlugin):
    name = "simulator"
    interval_seconds = 3
    enabled = True

    async def fetch(self) -> list[GeoThreatEvent]:
        # 1–3 events par tick pour une carte vivante
        n = random.randint(1, 3)
        return [self._one() for _ in range(n)]

    def _one(self) -> GeoThreatEvent:
        codes = list(COUNTRY_CENTROIDS.keys())
        dest = random.choice(codes)
        src = random.choice([c for c in codes if c != dest])
        dlat, dlng, dname = COUNTRY_CENTROIDS[dest]
        slat, slng, sname = COUNTRY_CENTROIDS[src]

        # jitter pour éviter le stacking parfait
        dlat += random.uniform(-2.5, 2.5)
        dlng += random.uniform(-3.5, 3.5)

        ttype = random.choices(
            list(ThreatType),
            weights=[18, 4, 14, 10, 14, 8, 10, 8, 8, 6],
            k=1,
        )[0]
        sev = random.choices(
            list(ThreatSeverity),
            weights=[18, 32, 30, 20],
            k=1,
        )[0]
        cvss = {
            ThreatSeverity.critical: round(random.uniform(9.0, 10.0), 1),
            ThreatSeverity.high: round(random.uniform(7.0, 8.9), 1),
            ThreatSeverity.medium: round(random.uniform(4.0, 6.9), 1),
            ThreatSeverity.low: round(random.uniform(0.1, 3.9), 1),
        }[sev]

        cve = None
        if ttype in (ThreatType.cve, ThreatType.zero_day) or random.random() < 0.35:
            cve = f"CVE-2026-{random.randint(10000, 99999)}"

        has_arc = ttype in (ThreatType.apt, ThreatType.ransomware, ThreatType.botnet, ThreatType.campaign) or random.random() < 0.45
        campaign = random.choice(CAMPAIGNS) if ttype in (ThreatType.ransomware, ThreatType.apt, ThreatType.campaign) or random.random() < 0.3 else None

        return GeoThreatEvent(
            type=ttype,
            latitude=dlat,
            longitude=dlng,
            country=dest,
            country_name=dname,
            severity=sev,
            source=random.choice(["NVD", "CISA KEV", "OTX", "OpenPhish", "URLHaus", "GreyNoise", "MISP", "THN"]),
            timestamp=datetime.utcnow() - timedelta(seconds=random.randint(0, 8)),
            confidence=round(random.uniform(0.55, 0.98), 2),
            cve=cve,
            cvss=cvss,
            epss=round(random.uniform(0.01, 0.95), 3) if cve else None,
            ioc=[
                f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
                f"evil-{random.randint(100,999)}.{random.choice(['ru','cn','top','xyz'])}",
            ][: random.randint(1, 2)],
            campaign=campaign,
            title=f"{TITLES[ttype]} — {dname}",
            description=(
                f"{TITLES[ttype]} targeting assets in {dname}. "
                f"{'Linked to ' + campaign + '. ' if campaign else ''}"
                f"Observed via CTI correlation. Confidence automated."
            ),
            source_country=src if has_arc else None,
            destination_country=dest if has_arc else None,
            source_lat=slat if has_arc else None,
            source_lng=slng if has_arc else None,
            dest_lat=dlat if has_arc else None,
            dest_lng=dlng if has_arc else None,
            mitre=random.choice(ATTACK_TECH),
            recommendations=[
                "Block IoCs at perimeter / DNS firewall",
                "Hunt for related TTPs in EDR/SIEM",
                "Patch related CVE if applicable",
                "Share STIX package with CERT partners",
            ],
            links=[
                f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            ],
            raw={"plugin": self.name, "src_name": sname},
        )
