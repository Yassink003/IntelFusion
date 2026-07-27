from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.expert import Expert
from app.services import groq_client
from app.services.experts_seed import SEED_EXPERTS

router = APIRouter(prefix="/experts", tags=["experts"])


class ConsultRequest(BaseModel):
    message: str


class ConsultResponse(BaseModel):
    expert_id: str
    expert_name: str
    answer: str
    confidence: float


@router.get("")
def list_experts(db: Session = Depends(get_db)):
    experts = db.query(Expert).filter(Expert.is_active.is_(True)).order_by(Expert.name).all()
    return [
        {
            "id": e.id,
            "name": e.name,
            "title": e.title,
            "specialty": e.specialty,
            "bio": e.bio,
            "status": e.status,
            "avatar_color": e.avatar_color,
            "logo_key": getattr(e, "logo_key", None) or "shield",
            "years_experience": e.years_experience,
            "languages": e.languages,
        }
        for e in experts
    ]


@router.post("/{expert_id}/consult", response_model=ConsultResponse)
def consult_expert(expert_id: str, payload: ConsultRequest, db: Session = Depends(get_db)):
    expert = db.query(Expert).filter(Expert.id == expert_id).first()
    if not expert:
        raise HTTPException(status_code=404, detail="Expert introuvable.")
    if expert.status == "offline":
        raise HTTPException(status_code=503, detail=f"{expert.name} est hors ligne pour le moment.")

    system = (
        f"Tu es {expert.name}, {expert.title}, expert en {expert.specialty}. "
        f"Bio: {expert.bio or 'Expert cybersécurité senior.'}. "
        "Réponds en français, de façon concrète et opérationnelle, "
        "comme un consultant en cybersécurité. Limite ta réponse à 180 mots."
    )
    answer = groq_client.chat_completion(system, payload.message)
    return ConsultResponse(
        expert_id=expert.id,
        expert_name=expert.name,
        answer=answer,
        confidence=0.85 if groq_client.is_configured() else 0.4,
    )


def seed_experts(db: Session) -> int:
    if db.query(Expert).count() > 0:
        return 0
    created = 0
    for data in SEED_EXPERTS:
        db.add(Expert(**data))
        created += 1
    db.commit()
    return created
