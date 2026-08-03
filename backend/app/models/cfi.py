import uuid
from datetime import datetime

from sqlalchemy import Column, DateTime, Float, Integer, String, Text

from app.db.database import Base


class FraudReport(Base):
    """Signalement de fraude numérique (SMS, email, web, call…)."""

    __tablename__ = "fraud_reports"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    source = Column(String, default="manual")  # manual / sms / email / web / hotline
    channel = Column(String, default="sms")  # sms / url / email / social / call
    raw_content = Column(Text, nullable=False)
    reporter = Column(String, nullable=True)
    fraud_type = Column(String, nullable=True)  # phishing_bank, fake_delivery, otp_scam…
    status = Column(String, default="new")  # new / analyzing / correlated / reported
    risk_score = Column(Float, default=0.0)
    severity = Column(String, default="unknown")
    extracted_sms = Column(Text, nullable=True)
    extracted_urls = Column(Text, nullable=True)  # JSON list
    extracted_iocs = Column(Text, nullable=True)  # JSON list
    enrichment = Column(Text, nullable=True)  # JSON pipeline stages
    campaign_id = Column(String(36), nullable=True, index=True)
    investigation_report = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class FraudCampaign(Base):
    """Campagne de fraude corrélée à partir de plusieurs signalements."""

    __tablename__ = "fraud_campaigns"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    fraud_type = Column(String, nullable=True)
    status = Column(String, default="active")  # active / monitoring / closed
    confidence = Column(Float, default=0.5)
    shared_iocs = Column(Text, nullable=True)  # JSON
    report_count = Column(Integer, default=1)
    summary = Column(Text, nullable=True)
    cti_report = Column(Text, nullable=True)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
