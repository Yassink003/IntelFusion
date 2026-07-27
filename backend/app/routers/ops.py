from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.expert import Expert
from app.models.ops import IncidentTicket, WatchlistItem, compute_sla_due
from app.services import groq_client

router = APIRouter(tags=["ops"])


# —— Watchlist ——

class WatchlistCreate(BaseModel):
    value: str
    ioc_type: str = "unknown"
    asset: str | None = None
    stix_labels: str | None = None
    notes: str | None = None


@router.get("/watchlist")
def list_watchlist(db: Session = Depends(get_db)):
    rows = db.query(WatchlistItem).order_by(WatchlistItem.created_at.desc()).all()
    return [
        {
            "id": r.id,
            "value": r.value,
            "ioc_type": r.ioc_type,
            "asset": r.asset,
            "stix_labels": (r.stix_labels or "").split(",") if r.stix_labels else [],
            "notes": r.notes,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.post("/watchlist")
def add_watchlist(payload: WatchlistCreate, db: Session = Depends(get_db)):
    item = WatchlistItem(
        value=payload.value.strip(),
        ioc_type=payload.ioc_type,
        asset=payload.asset,
        stix_labels=payload.stix_labels,
        notes=payload.notes,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"id": item.id, "value": item.value}


@router.delete("/watchlist/{item_id}")
def delete_watchlist(item_id: str, db: Session = Depends(get_db)):
    item = db.query(WatchlistItem).filter(WatchlistItem.id == item_id).first()
    if not item:
        raise HTTPException(404, "Introuvable")
    db.delete(item)
    db.commit()
    return {"deleted": item_id}


# —— Tickets / Escalation ——

class TicketCreate(BaseModel):
    title: str
    description: str | None = None
    severity: str = "medium"
    priority: str = "P2"
    assigned_expert_id: str | None = None
    source: str = "manual"
    chat_summary: str | None = None
    stix_labels: str | None = None


class TicketUpdate(BaseModel):
    status: str | None = None
    assigned_expert_id: str | None = None
    priority: str | None = None
    severity: str | None = None


class EscalateRequest(BaseModel):
    title: str
    chat_summary: str
    severity: str = "high"
    preferred_specialty: str | None = None


@router.get("/tickets")
def list_tickets(db: Session = Depends(get_db)):
    rows = db.query(IncidentTicket).order_by(IncidentTicket.created_at.desc()).limit(100).all()
    now = datetime.utcnow()
    out = []
    for t in rows:
        sla_breached = bool(t.sla_due_at and t.status not in {"resolved"} and t.sla_due_at < now)
        out.append({
            "id": t.id,
            "title": t.title,
            "description": t.description,
            "severity": t.severity,
            "status": t.status,
            "priority": t.priority,
            "sla_hours": t.sla_hours,
            "sla_due_at": t.sla_due_at.isoformat() if t.sla_due_at else None,
            "sla_breached": sla_breached,
            "assigned_expert_id": t.assigned_expert_id,
            "assigned_expert_name": t.assigned_expert_name,
            "source": t.source,
            "chat_summary": t.chat_summary,
            "stix_labels": (t.stix_labels or "").split(",") if t.stix_labels else [],
            "created_at": t.created_at.isoformat() if t.created_at else None,
        })
    return out


@router.post("/tickets")
def create_ticket(payload: TicketCreate, db: Session = Depends(get_db)):
    expert_name = None
    if payload.assigned_expert_id:
        ex = db.query(Expert).filter(Expert.id == payload.assigned_expert_id).first()
        if ex:
            expert_name = ex.name
    due = compute_sla_due(payload.priority)
    from app.models.ops import SLA_HOURS
    ticket = IncidentTicket(
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        priority=payload.priority,
        sla_hours=SLA_HOURS.get(payload.priority, 24),
        sla_due_at=due,
        assigned_expert_id=payload.assigned_expert_id,
        assigned_expert_name=expert_name,
        status="assigned" if payload.assigned_expert_id else "open",
        source=payload.source,
        chat_summary=payload.chat_summary,
        stix_labels=payload.stix_labels,
    )
    db.add(ticket)
    db.commit()
    db.refresh(ticket)
    return {"id": ticket.id, "sla_due_at": ticket.sla_due_at.isoformat(), "assigned_expert_name": expert_name}


@router.patch("/tickets/{ticket_id}")
def update_ticket(ticket_id: str, payload: TicketUpdate, db: Session = Depends(get_db)):
    t = db.query(IncidentTicket).filter(IncidentTicket.id == ticket_id).first()
    if not t:
        raise HTTPException(404, "Ticket introuvable")
    if payload.status:
        t.status = payload.status
    if payload.priority:
        t.priority = payload.priority
        from app.models.ops import SLA_HOURS
        t.sla_hours = SLA_HOURS.get(payload.priority, 24)
        t.sla_due_at = compute_sla_due(payload.priority, t.created_at)
    if payload.severity:
        t.severity = payload.severity
    if payload.assigned_expert_id:
        ex = db.query(Expert).filter(Expert.id == payload.assigned_expert_id).first()
        if not ex:
            raise HTTPException(404, "Expert introuvable")
        t.assigned_expert_id = ex.id
        t.assigned_expert_name = ex.name
        if t.status == "open":
            t.status = "assigned"
    t.updated_at = datetime.utcnow()
    db.commit()
    return {"id": t.id, "status": t.status}


@router.post("/tickets/escalate")
def escalate_from_chat(payload: EscalateRequest, db: Session = Depends(get_db)):
    """Handoff chatbot → expert humain + ticket SLA."""
    q = db.query(Expert).filter(Expert.is_active.is_(True), Expert.status != "offline")
    if payload.preferred_specialty:
        q = q.filter(Expert.specialty.ilike(f"%{payload.preferred_specialty}%"))
    expert = q.order_by(Expert.status.asc()).first()  # online before busy ideally
    if not expert:
        expert = db.query(Expert).filter(Expert.is_active.is_(True)).first()

    priority = "P1" if payload.severity in {"critical", "high"} else "P2"
    due = compute_sla_due(priority)
    from app.models.ops import SLA_HOURS

    ticket = IncidentTicket(
        title=payload.title,
        description="Escalade automatique depuis le chatbot VIGIL",
        severity=payload.severity,
        priority=priority,
        sla_hours=SLA_HOURS.get(priority, 24),
        sla_due_at=due,
        assigned_expert_id=expert.id if expert else None,
        assigned_expert_name=expert.name if expert else None,
        status="assigned" if expert else "open",
        source="chatbot",
        chat_summary=payload.chat_summary,
        stix_labels="incident,escalation",
    )
    db.add(ticket)
    db.commit()
    db.refresh(ticket)

    # Message expert (brief)
    brief = None
    if expert and groq_client.is_configured():
        brief = groq_client.chat_completion(
            f"Tu es {expert.name}, {expert.title}. Résume en 3 bullets l'action immédiate pour cet incident.",
            payload.chat_summary[:1500],
        )

    return {
        "ticket_id": ticket.id,
        "priority": priority,
        "sla_due_at": due.isoformat(),
        "assigned_expert": expert.name if expert else None,
        "expert_id": expert.id if expert else None,
        "expert_brief": brief,
        "message": f"Incident escaladé vers {expert.name if expert else 'la file SOC'} ({priority}).",
    }
