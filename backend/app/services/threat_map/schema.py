"""
Modèle normalisé pour le Global Cyber Threat Map.
Tous les plugins produisent ce schéma commun.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class ThreatSeverity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class ThreatType(str, Enum):
    cve = "cve"
    zero_day = "zero_day"
    ransomware = "ransomware"
    apt = "apt"
    malware = "malware"
    botnet = "botnet"
    phishing = "phishing"
    campaign = "campaign"
    incident = "incident"
    ioc = "ioc"


class GeoThreatEvent(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    type: ThreatType = ThreatType.incident
    latitude: float
    longitude: float
    country: str = "UNK"
    country_name: str | None = None
    severity: ThreatSeverity = ThreatSeverity.medium
    source: str = "unknown"
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    confidence: float = Field(default=0.7, ge=0, le=1)
    cve: str | None = None
    cvss: float | None = None
    epss: float | None = None
    ioc: list[str] = Field(default_factory=list)
    campaign: str | None = None
    title: str = "Threat event"
    description: str = ""
    source_country: str | None = None
    destination_country: str | None = None
    source_lat: float | None = None
    source_lng: float | None = None
    dest_lat: float | None = None
    dest_lng: float | None = None
    mitre: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    links: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)

    def to_public(self) -> dict[str, Any]:
        d = self.model_dump(mode="json")
        d.pop("raw", None)
        return d


# Centroïdes pays (approx) pour arcs / heatmap
COUNTRY_CENTROIDS: dict[str, tuple[float, float, str]] = {
    "US": (39.8, -98.5, "United States"),
    "CN": (35.8, 104.2, "China"),
    "RU": (61.5, 105.3, "Russia"),
    "KP": (40.3, 127.5, "North Korea"),
    "IR": (32.4, 53.7, "Iran"),
    "GB": (54.0, -2.0, "United Kingdom"),
    "FR": (46.2, 2.2, "France"),
    "DE": (51.1, 10.4, "Germany"),
    "NL": (52.1, 5.3, "Netherlands"),
    "UA": (48.4, 31.2, "Ukraine"),
    "IL": (31.0, 34.8, "Israel"),
    "IN": (20.6, 78.9, "India"),
    "JP": (36.2, 138.2, "Japan"),
    "KR": (35.9, 127.8, "South Korea"),
    "BR": (-14.2, -51.9, "Brazil"),
    "AU": (-25.3, 133.8, "Australia"),
    "CA": (56.1, -106.3, "Canada"),
    "MA": (31.8, -7.1, "Morocco"),
    "AE": (23.4, 53.8, "UAE"),
    "SG": (1.3, 103.8, "Singapore"),
    "TR": (38.9, 35.2, "Turkey"),
    "PL": (51.9, 19.1, "Poland"),
    "IT": (41.9, 12.6, "Italy"),
    "ES": (40.4, -3.7, "Spain"),
    "SE": (60.1, 18.6, "Sweden"),
    "NO": (60.5, 8.5, "Norway"),
    "FI": (61.9, 25.7, "Finland"),
    "ZA": (-30.6, 22.9, "South Africa"),
    "NG": (9.1, 8.7, "Nigeria"),
    "MX": (23.6, -102.5, "Mexico"),
    "AR": (-38.4, -63.6, "Argentina"),
    "PK": (30.4, 69.3, "Pakistan"),
    "VN": (14.1, 108.3, "Vietnam"),
    "TH": (15.9, 100.9, "Thailand"),
    "ID": (-0.8, 113.9, "Indonesia"),
    "TW": (23.7, 120.9, "Taiwan"),
    "HK": (22.3, 114.2, "Hong Kong"),
}
