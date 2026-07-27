from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.alert import Alert
from app.models.threat import ThreatEvent

router = APIRouter(prefix="/alerts", tags=["alerts"])


class StatusUpdate(BaseModel):
    status: str


@router.get("")
def list_alerts(limit: int = 50, db: Session = Depends(get_db)):
    rows = db.query(Alert).order_by(Alert.created_at.desc()).limit(limit).all()
    return [
        {
            "id": a.id,
            "title": a.title,
            "message": a.message,
            "status": a.status,
            "severity": a.severity or "medium",
            "created_at": a.created_at.isoformat() if a.created_at else "",
        }
        for a in rows
    ]


@router.patch("/{alert_id}")
def update_alert(alert_id: str, payload: StatusUpdate, db: Session = Depends(get_db)):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alerte introuvable.")
    if payload.status not in {"new", "acknowledged", "resolved"}:
        raise HTTPException(status_code=400, detail="Statut invalide.")
    alert.status = payload.status
    db.commit()
    return {"id": alert.id, "status": alert.status}


def seed_alerts_from_threats(db: Session) -> int:
    if db.query(Alert).count() > 0:
        return 0
    criticals = (
        db.query(ThreatEvent)
        .filter(ThreatEvent.severity.in_(["critical", "high"]))
        .limit(5)
        .all()
    )
    created = 0
    for t in criticals:
        db.add(Alert(
            threat_event_id=t.id,
            title=t.title[:120],
            message=t.description or "Événement critique détecté par VIGIL CTI.",
            status="new",
            severity=t.severity,
        ))
        created += 1
    if created == 0:
        db.add(Alert(
            title="Surveillance active — aucune alerte critique",
            message="Le moteur VIGIL surveille les flux NVD / OSINT. Aucune alerte haute priorité pour l'instant.",
            status="new",
            severity="low",
        ))
        created = 1
    db.commit()
    return created
