import uuid
from datetime import datetime

from sqlalchemy import Column, DateTime, ForeignKey, String, Text

from app.db.database import Base


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    threat_event_id = Column(String(36), ForeignKey("threat_events.id"), nullable=True)
    title = Column(String, nullable=False)
    message = Column(Text, nullable=False)
    status = Column(String, default="new")  # new / acknowledged / resolved
    severity = Column(String, default="medium")
    created_at = Column(DateTime, default=datetime.utcnow)
