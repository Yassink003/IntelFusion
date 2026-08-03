from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.cfi import FraudCampaign, FraudReport
from app.services.cfi_export import EXPORT_FORMATS, as_download_response, export_report
from app.services.cfi_pipeline import (
    PIPELINE_STEPS,
    campaign_to_dict,
    report_to_dict,
    run_pipeline,
)

router = APIRouter(prefix="/cfi", tags=["cyber-fraud-intelligence"])


class ReportIn(BaseModel):
    content: str = Field(..., min_length=5)
    source: str = "manual"
    channel: str = "sms"
    reporter: str | None = None


@router.get("/pipeline")
def pipeline_definition():
    return {
        "name": "Cyber Fraud Intelligence",
        "market": "Maroc",
        "steps": PIPELINE_STEPS,
        "export_formats": list(EXPORT_FORMATS),
        "description": (
            "Signalement → SMS → URL → IOC → WHOIS → DNS → VirusTotal → "
            "OpenPhish → Corrélation → Campagne → Features → Rapport CTI"
        ),
    }


@router.post("/reports")
def create_and_analyze(payload: ReportIn, db: Session = Depends(get_db)):
    report = FraudReport(
        raw_content=payload.content.strip(),
        source=payload.source,
        channel=payload.channel,
        reporter=payload.reporter,
        status="new",
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    report = run_pipeline(db, report)
    return report_to_dict(report)


@router.get("/reports")
def list_reports(limit: int = 50, db: Session = Depends(get_db)):
    rows = db.query(FraudReport).order_by(FraudReport.created_at.desc()).limit(limit).all()
    return [report_to_dict(r) for r in rows]


@router.get("/reports/{report_id}")
def get_report(report_id: str, db: Session = Depends(get_db)):
    report = db.query(FraudReport).filter(FraudReport.id == report_id).first()
    if not report:
        raise HTTPException(404, "Signalement introuvable")
    return report_to_dict(report)


@router.get("/reports/{report_id}/export")
def export_cfi_report(report_id: str, format: str = "pdf", db: Session = Depends(get_db)):
    """Télécharge le rapport: pdf | json | csv | markdown | html | stix | debug."""
    report = db.query(FraudReport).filter(FraudReport.id == report_id).first()
    if not report:
        raise HTTPException(404, "Signalement introuvable")
    data = report_to_dict(report)
    try:
        content, media, filename = export_report(data, format)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    return as_download_response(content, media, filename)


@router.get("/export-formats")
def list_export_formats():
    return {
        "formats": [
            {"id": "pdf", "label": "PDF CTI", "mime": "application/pdf", "desc": "Rapport équipe CTI"},
            {"id": "json", "label": "JSON", "mime": "application/json", "desc": "Données structurées"},
            {"id": "csv", "label": "CSV", "mime": "text/csv", "desc": "IOC & métadonnées"},
            {"id": "markdown", "label": "Markdown", "mime": "text/markdown", "desc": "Rapport narratif"},
            {"id": "html", "label": "HTML", "mime": "text/html", "desc": "Rapport web"},
            {"id": "stix", "label": "STIX 2.1", "mime": "application/stix+json", "desc": "Partage CTI"},
            {"id": "debug", "label": "Debug JSON", "mime": "application/json", "desc": "Traçabilité scoring / preuves"},
        ]
    }


@router.get("/campaigns")
def list_campaigns(limit: int = 30, db: Session = Depends(get_db)):
    rows = db.query(FraudCampaign).order_by(FraudCampaign.last_seen.desc()).limit(limit).all()
    return [campaign_to_dict(c, db) for c in rows]


@router.get("/campaigns/{campaign_id}")
def get_campaign(campaign_id: str, db: Session = Depends(get_db)):
    camp = db.query(FraudCampaign).filter(FraudCampaign.id == campaign_id).first()
    if not camp:
        raise HTTPException(404, "Campagne introuvable")
    return campaign_to_dict(camp, db)


@router.get("/stats")
def cfi_stats(db: Session = Depends(get_db)):
    total = db.query(FraudReport).count()
    campaigns = db.query(FraudCampaign).count()
    high = db.query(FraudReport).filter(FraudReport.severity.in_(["high", "critical"])).count()
    return {
        "reports": total,
        "campaigns": campaigns,
        "high_risk": high,
        "pipeline_steps": len(PIPELINE_STEPS),
    }
