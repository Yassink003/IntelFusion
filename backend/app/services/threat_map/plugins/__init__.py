"""Registre des plugins Threat Map."""
from __future__ import annotations

from app.services.threat_map.plugins.base import ThreatSourcePlugin
from app.services.threat_map.plugins.nvd import NvdPlugin
from app.services.threat_map.plugins.openphish import OpenPhishPlugin
from app.services.threat_map.plugins.rss_intel import RssIntelPlugin
from app.services.threat_map.plugins.simulator import SimulatorPlugin


def load_plugins() -> list[ThreatSourcePlugin]:
    plugins: list[ThreatSourcePlugin] = [
        SimulatorPlugin(),
        NvdPlugin(),
        OpenPhishPlugin(),
        RssIntelPlugin(),
    ]
    return [p for p in plugins if p.enabled]
