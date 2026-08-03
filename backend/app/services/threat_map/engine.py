"""
Moteur de collecte asynchrone — orchestre les plugins Threat Map.
Remplace Celery pour un déploiement léger (peut être branché Redis/Celery plus tard).
"""
from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from loguru import logger

from app.services.threat_map.hub import hub
from app.services.threat_map.plugins import load_plugins

if TYPE_CHECKING:
    from app.services.threat_map.plugins.base import ThreatSourcePlugin


class ThreatMapEngine:
    def __init__(self):
        self._task: asyncio.Task | None = None
        self._running = False
        self.plugins: list[ThreatSourcePlugin] = []

    async def start(self) -> None:
        if self._running:
            return
        self.plugins = load_plugins()
        self._running = True
        self._task = asyncio.create_task(self._loop(), name="threat-map-engine")
        logger.info(f"Threat Map engine started — plugins: {[p.name for p in self.plugins]}")

    async def stop(self) -> None:
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        logger.info("Threat Map engine stopped")

    async def _loop(self) -> None:
        # Seed initial burst
        sim = next((p for p in self.plugins if p.name == "simulator"), None)
        if sim:
            for _ in range(40):
                events = await sim.fetch()
                await hub.publish_many(events)
                await asyncio.sleep(0.05)

        last_run: dict[str, float] = {}
        tick = 0.0
        while self._running:
            try:
                now = asyncio.get_event_loop().time()
                for plugin in self.plugins:
                    last = last_run.get(plugin.name, 0)
                    if now - last >= plugin.interval_seconds:
                        try:
                            events = await plugin.fetch()
                            if events:
                                await hub.publish_many(events)
                                logger.debug(f"Plugin {plugin.name}: +{len(events)} events")
                        except Exception as exc:  # noqa: BLE001
                            logger.warning(f"Plugin {plugin.name} error: {exc}")
                        last_run[plugin.name] = now
                tick += 1
                await asyncio.sleep(1.0)
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                logger.error(f"Threat Map engine loop: {exc}")
                await asyncio.sleep(2)


engine = ThreatMapEngine()
