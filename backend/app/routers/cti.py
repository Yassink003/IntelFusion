from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.threat import ThreatEvent
from app.services.cti_collector import collect_all

router = APIRouter(prefix="/cti", tags=["cti"])


class TagUpdate(BaseModel):
    stix_labels: str | None = None
    asset: str | None = None


@router.post("/collect")
def trigger_collection(db: Session = Depends(get_db)):
    events = collect_all()
    created = 0
    for e in events:
        exists = None
        if e.get("cve_id"):
            exists = db.query(ThreatEvent).filter(ThreatEvent.cve_id == e["cve_id"]).first()
        if exists:
            continue
        payload = {k: v for k, v in e.items() if k in ThreatEvent.__table__.columns.keys()}
        db.add(ThreatEvent(**payload))
        created += 1
    db.commit()
    return {"fetched": len(events), "created": created}


@router.get("/events")
def list_events(
    limit: int = 50,
    severity: str | None = None,
    source: str | None = None,
    asset: str | None = None,
    stix: str | None = None,
    q: str | None = None,
    db: Session = Depends(get_db),
):
    query = db.query(ThreatEvent).order_by(ThreatEvent.collected_at.desc())
    if severity:
        query = query.filter(ThreatEvent.severity == severity.lower())
    if source:
        query = query.filter(ThreatEvent.source.ilike(f"%{source}%"))
    if asset:
        query = query.filter(ThreatEvent.asset.ilike(f"%{asset}%"))
    if stix:
        query = query.filter(ThreatEvent.stix_labels.ilike(f"%{stix}%"))
    if q:
        like = f"%{q}%"
        query = query.filter(
            (ThreatEvent.title.ilike(like))
            | (ThreatEvent.description.ilike(like))
            | (ThreatEvent.cve_id.ilike(like))
        )
    events = query.limit(limit).all()
    return [
        {
            "id": str(e.id),
            "source": e.source,
            "title": e.title,
            "description": e.description,
            "severity": e.severity,
            "cve_id": e.cve_id,
            "country_origin": e.country_origin,
            "country_target": e.country_target,
            "latitude": e.latitude,
            "longitude": e.longitude,
            "asset": getattr(e, "asset", None),
            "stix_labels": (getattr(e, "stix_labels", None) or "").split(",") if getattr(e, "stix_labels", None) else [],
            "collected_at": e.collected_at,
        }
        for e in events
    ]


@router.patch("/events/{event_id}")
def tag_event(event_id: str, payload: TagUpdate, db: Session = Depends(get_db)):
    e = db.query(ThreatEvent).filter(ThreatEvent.id == event_id).first()
    if not e:
        return {"error": "not_found"}
    if payload.stix_labels is not None:
        e.stix_labels = payload.stix_labels
    if payload.asset is not None:
        e.asset = payload.asset
    db.commit()
    return {"id": e.id, "stix_labels": e.stix_labels, "asset": e.asset}


@router.get("/cves")
def list_cves(limit: int = 30, db: Session = Depends(get_db)):
    events = (
        db.query(ThreatEvent)
        .filter(ThreatEvent.cve_id.isnot(None))
        .order_by(ThreatEvent.collected_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": e.id,
            "cve_id": e.cve_id,
            "title": e.title,
            "description": e.description,
            "severity": e.severity,
            "source": e.source,
            "asset": getattr(e, "asset", None),
            "stix_labels": (getattr(e, "stix_labels", None) or "").split(",") if getattr(e, "stix_labels", None) else [],
            "collected_at": e.collected_at.isoformat() if e.collected_at else None,
        }
        for e in events
    ]


@router.get("/filters/meta")
def filters_meta(db: Session = Depends(get_db)):
    sources = [r[0] for r in db.query(ThreatEvent.source).distinct().all() if r[0]]
    severities = [r[0] for r in db.query(ThreatEvent.severity).distinct().all() if r[0]]
    assets = [r[0] for r in db.query(ThreatEvent.asset).distinct().all() if r[0]]
    return {
        "sources": sources or ["NVD", "OTX", "MISP"],
        "severities": severities or ["critical", "high", "medium", "low"],
        "assets": assets or ["infrastructure", "network", "enterprise"],
        "stix_types": ["indicator", "malware", "vulnerability", "threat-actor", "attack-pattern", "campaign"],
    }
