import uuid
from datetime import datetime

from sqlalchemy import Column, DateTime, Float, String, Text

from app.db.database import Base


class ThreatEvent(Base):
    """Un evenement de menace collecte depuis une source CTI (CVE, MISP, etc.)."""

    __tablename__ = "threat_events"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    source = Column(String, nullable=False)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String, default="unknown")
    cve_id = Column(String, nullable=True, index=True)
    country_origin = Column(String, nullable=True)
    country_target = Column(String, nullable=True)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    raw_data = Column(Text, nullable=True)
    asset = Column(String, nullable=True)
    stix_labels = Column(String, nullable=True)  # csv STIX labels
    collected_at = Column(DateTime, default=datetime.utcnow)
