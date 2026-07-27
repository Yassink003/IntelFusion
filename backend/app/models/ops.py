import uuid
from datetime import datetime, timedelta

from sqlalchemy import Column, DateTime, Integer, String, Text

from app.db.database import Base


class WatchlistItem(Base):
    __tablename__ = "watchlist_items"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    value = Column(String, nullable=False, index=True)
    ioc_type = Column(String, default="unknown")
    asset = Column(String, nullable=True)  # asset / métier suivi
    stix_labels = Column(String, nullable=True)  # csv
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class IncidentTicket(Base):
    __tablename__ = "incident_tickets"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String, default="medium")  # low/medium/high/critical
    status = Column(String, default="open")  # open / assigned / in_progress / resolved
    priority = Column(String, default="P2")  # P1/P2/P3
    sla_hours = Column(Integer, default=24)
    sla_due_at = Column(DateTime, nullable=True)
    assigned_expert_id = Column(String(36), nullable=True)
    assigned_expert_name = Column(String, nullable=True)
    source = Column(String, default="manual")  # manual / chatbot / cti
    chat_summary = Column(Text, nullable=True)
    stix_labels = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


SLA_HOURS = {"P1": 4, "P2": 24, "P3": 72}


def compute_sla_due(priority: str, created: datetime | None = None) -> datetime:
    hours = SLA_HOURS.get(priority, 24)
    return (created or datetime.utcnow()) + timedelta(hours=hours)
