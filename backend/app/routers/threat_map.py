"""API + WebSocket Global Cyber Threat Map."""
from __future__ import annotations

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from app.services.threat_map.engine import engine
from app.services.threat_map.hub import hub
from app.services.threat_map.plugins import load_plugins

router = APIRouter(prefix="/threat-map", tags=["global-threat-map"])


@router.get("/events")
def list_events(
    hours: float = Query(24, ge=0.1, le=168),
    limit: int = Query(1500, ge=1, le=10000),
    severity: str | None = None,
    type: str | None = None,
    country: str | None = None,
    source: str | None = None,
):
    events = hub.history(hours=hours, limit=limit)
    if severity:
        wanted = {s.strip().lower() for s in severity.split(",")}
        events = [e for e in events if (e.get("severity") or "").lower() in wanted]
    if type:
        wanted = {s.strip().lower() for s in type.split(",")}
        events = [e for e in events if (e.get("type") or "").lower() in wanted]
    if country:
        wanted = {s.strip().upper() for s in country.split(",")}
        events = [e for e in events if (e.get("country") or "").upper() in wanted]
    if source:
        wanted = {s.strip().lower() for s in source.split(",")}
        events = [e for e in events if (e.get("source") or "").lower() in wanted]
    return {"count": len(events), "events": events}


@router.get("/stats")
def stats():
    return hub.compute_stats()


@router.get("/heatmap")
def heatmap():
    return {"countries": hub.country_heatmap()}


@router.get("/plugins")
def plugins():
    return {
        "plugins": [
            {"name": p.name, "enabled": p.enabled, "interval_seconds": p.interval_seconds}
            for p in load_plugins()
        ],
        "engine_running": engine._running,
        "buffer": hub.size,
    }


@router.websocket("/ws")
async def threat_map_ws(websocket: WebSocket):
    await hub.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        hub.disconnect(websocket)
    except Exception:
        hub.disconnect(websocket)
