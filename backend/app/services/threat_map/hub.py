"""
Hub WebSocket + ring buffer pour le Global Cyber Threat Map.
Thread-safe pour asyncio.
"""
from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timedelta
from typing import Any

from fastapi import WebSocket
from loguru import logger

from app.services.threat_map.schema import GeoThreatEvent


class ThreatMapHub:
    def __init__(self, maxlen: int = 10000):
        self._events: deque[dict[str, Any]] = deque(maxlen=maxlen)
        self._clients: set[WebSocket] = set()
        self._lock = asyncio.Lock()
        self.last_push_at: datetime | None = None
        self.stats_counters: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total": 0,
        }

    @property
    def size(self) -> int:
        return len(self._events)

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._clients.add(ws)
        # snapshot initial (derniers 200)
        snapshot = list(self._events)[-200:]
        await ws.send_json({"type": "snapshot", "events": snapshot, "stats": self.compute_stats()})

    def disconnect(self, ws: WebSocket) -> None:
        self._clients.discard(ws)

    async def publish(self, event: GeoThreatEvent) -> None:
        payload = event.to_public()
        async with self._lock:
            self._events.append(payload)
            sev = payload.get("severity") or "medium"
            if sev in self.stats_counters:
                self.stats_counters[sev] += 1
            self.stats_counters["total"] += 1
            self.last_push_at = datetime.utcnow()

        dead: list[WebSocket] = []
        message = {"type": "event", "event": payload}
        for ws in list(self._clients):
            try:
                await ws.send_json(message)
            except Exception:  # noqa: BLE001
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

    async def publish_many(self, events: list[GeoThreatEvent]) -> None:
        for e in events:
            await self.publish(e)

    def history(self, hours: float = 24, limit: int = 2000) -> list[dict]:
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        out = []
        for e in self._events:
            ts = e.get("timestamp")
            try:
                if isinstance(ts, str):
                    dt = datetime.fromisoformat(ts.replace("Z", ""))
                else:
                    dt = ts
                if dt >= cutoff:
                    out.append(e)
            except Exception:  # noqa: BLE001
                out.append(e)
        return out[-limit:]

    def compute_stats(self) -> dict[str, Any]:
        events = list(self._events)
        by_country: dict[str, int] = {}
        by_apt: dict[str, int] = {}
        by_malware: dict[str, int] = {}
        by_cve: dict[str, int] = {}
        sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for e in events:
            s = e.get("severity") or "medium"
            if s in sev:
                sev[s] += 1
            c = e.get("country") or "UNK"
            by_country[c] = by_country.get(c, 0) + 1
            if e.get("type") == "apt" and e.get("campaign"):
                by_apt[e["campaign"]] = by_apt.get(e["campaign"], 0) + 1
            if e.get("type") in ("malware", "ransomware", "botnet") and e.get("campaign"):
                by_malware[e["campaign"]] = by_malware.get(e["campaign"], 0) + 1
            if e.get("cve"):
                by_cve[e["cve"]] = by_cve.get(e["cve"], 0) + 1

        def top(d: dict, n: int = 5):
            return sorted([{"name": k, "count": v} for k, v in d.items()], key=lambda x: -x["count"])[:n]

        age = None
        if self.last_push_at:
            age = max(0, int((datetime.utcnow() - self.last_push_at).total_seconds()))

        return {
            **sev,
            "total": len(events),
            "top_countries": top(by_country),
            "top_apt": top(by_apt),
            "top_malware": top(by_malware),
            "top_cve": top(by_cve),
            "updated_seconds_ago": age,
            "clients": len(self._clients),
            "buffer_size": len(events),
        }

    def country_heatmap(self) -> list[dict]:
        counts: dict[str, int] = {}
        for e in self._events:
            c = e.get("country") or "UNK"
            counts[c] = counts.get(c, 0) + 1
        mx = max(counts.values()) if counts else 1
        return [
            {"country": k, "count": v, "intensity": round(v / mx, 3)}
            for k, v in sorted(counts.items(), key=lambda x: -x[1])
        ]


hub = ThreatMapHub()
