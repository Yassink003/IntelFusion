import uuid
from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, String, Text

from app.db.database import Base


class Expert(Base):
    """Expert cybersécurité disponible pour consultation."""

    __tablename__ = "experts"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    title = Column(String, nullable=False)
    specialty = Column(String, nullable=False)
    bio = Column(Text, nullable=True)
    status = Column(String, default="online")  # online / busy / offline
    avatar_color = Column(String, default="#e07840")
    logo_key = Column(String, default="shield")  # emblem SVG côté frontend
    years_experience = Column(String, default="5+")
    languages = Column(String, default="FR, EN")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
