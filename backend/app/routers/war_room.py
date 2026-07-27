from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.services import war_room

router = APIRouter(prefix="/war-room", tags=["war-room"])


class ScenarioRequest(BaseModel):
    ioc: str | None = None


class NarrateRequest(BaseModel):
    scenario: dict
    event_id: str


class ReportRequest(BaseModel):
    scenario: dict
    narrative_lines: list[str] = []


@router.post("/scenario")
def create_scenario(payload: ScenarioRequest | None = None, db: Session = Depends(get_db)):
    ioc = payload.ioc if payload else None
    return war_room.build_scenario(db, seed_ioc=ioc)


@router.get("/scenario")
def get_scenario(ioc: str | None = None, db: Session = Depends(get_db)):
    return war_room.build_scenario(db, seed_ioc=ioc)


@router.post("/narrate")
def narrate(payload: NarrateRequest):
    return war_room.narrate_step(payload.scenario, payload.event_id)


@router.post("/report")
def board_report(payload: ReportRequest):
    return war_room.generate_board_report(payload.scenario, payload.narrative_lines)
