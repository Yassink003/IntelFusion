from datetime import datetime

from pydantic import BaseModel


class ThreatEventOut(BaseModel):
    id: str
    source: str
    title: str
    description: str | None = None
    severity: str
    cve_id: str | None = None
    country_origin: str | None = None
    country_target: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    collected_at: datetime

    class Config:
        from_attributes = True


class DashboardStats(BaseModel):
    total_events_24h: int
    critical_events_24h: int
    active_alerts: int
    top_sources: list[str]
