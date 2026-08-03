"""Interface plugin pour les sources CTI du Threat Map."""
from __future__ import annotations

from abc import ABC, abstractmethod

from app.services.threat_map.schema import GeoThreatEvent


class ThreatSourcePlugin(ABC):
    """Chaque source CTI est un plugin indépendant."""

    name: str = "base"
    enabled: bool = True
    interval_seconds: int = 120

    @abstractmethod
    async def fetch(self) -> list[GeoThreatEvent]:
        """Retourne des événements normalisés (liste peut être vide)."""

    def __repr__(self) -> str:
        return f"<Plugin {self.name} enabled={self.enabled}>"
