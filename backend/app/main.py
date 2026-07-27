from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from loguru import logger
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import hash_password
from app.db.database import Base, SessionLocal, engine
from app.models.threat import ThreatEvent
from app.models.user import User
from app.routers import alerts, auth, chatbot, cti, dashboard, enrich, experts, news, ops, osint, rag, reverse, war_room
from app.routers.alerts import seed_alerts_from_threats
from app.routers.experts import seed_experts
from app.services.cti_collector import collect_all
from app.services import rag_service

from app.models import alert as _alert  # noqa: F401
from app.models import chat as _chat  # noqa: F401
from app.models import expert as _expert  # noqa: F401
from app.models import ops as _ops  # noqa: F401
from app.models import threat as _threat  # noqa: F401
from app.models import user as _user  # noqa: F401

app = FastAPI(title=settings.APP_NAME)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.FRONTEND_ORIGIN, "http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(chatbot.router)
app.include_router(cti.router)
app.include_router(osint.router)
app.include_router(reverse.router)
app.include_router(dashboard.router)
app.include_router(news.router)
app.include_router(experts.router)
app.include_router(alerts.router)
app.include_router(rag.router)
app.include_router(enrich.router)
app.include_router(ops.router)
app.include_router(war_room.router)


def _migrate_columns():
    """Ajoute les colonnes nouvelles sur SQLite si absentes."""
    alters = [
        ("threat_events", "asset", "TEXT"),
        ("threat_events", "stix_labels", "TEXT"),
        ("experts", "logo_key", "TEXT"),
        ("alerts", "severity", "TEXT"),
    ]
    with engine.begin() as conn:
        for table, col, typ in alters:
            try:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {typ}"))
            except Exception:
                pass


def _seed_demo_user(db: Session) -> None:
    email = "admin@vigil.local"
    if db.query(User).filter(User.email == email).first():
        return
    db.add(User(
        email=email,
        hashed_password=hash_password("vigil123"),
        full_name="Admin VIGIL",
        is_admin=True,
    ))
    db.commit()
    logger.info("Compte démo créé : admin@vigil.local / vigil123")


def _seed_threats(db: Session) -> None:
    if db.query(ThreatEvent).count() > 0:
        return
    events = collect_all()
    for e in events:
        payload = {k: v for k, v in e.items() if k in ThreatEvent.__table__.columns.keys()}
        if e.get("cve_id"):
            exists = db.query(ThreatEvent).filter(ThreatEvent.cve_id == e["cve_id"]).first()
            if exists:
                continue
        db.add(ThreatEvent(**payload))
    db.commit()
    logger.info(f"CTI seed : {db.query(ThreatEvent).count()} événements")


def _patch_expert_logos(db: Session) -> None:
    from app.models.expert import Expert
    from app.services.experts_seed import SEED_EXPERTS
    by_name = {s["name"]: s.get("logo_key", "shield") for s in SEED_EXPERTS}
    for ex in db.query(Expert).all():
        if not getattr(ex, "logo_key", None) or ex.logo_key in (None, "", "shield"):
            if ex.name in by_name:
                ex.logo_key = by_name[ex.name]
    db.commit()


@app.on_event("startup")
def on_startup():
    if settings.DATABASE_URL.startswith("sqlite"):
        Path("data").mkdir(exist_ok=True)
    Base.metadata.create_all(bind=engine)
    _migrate_columns()
    db = SessionLocal()
    try:
        _seed_demo_user(db)
        seed_experts(db)
        _patch_expert_logos(db)
        _seed_threats(db)
        seed_alerts_from_threats(db)
    finally:
        db.close()
    try:
        n = rag_service.seed_knowledge_base()
        logger.info(f"RAG seed : {n} documents")
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"RAG seed skip: {exc}")


@app.get("/health")
def health():
    return {"status": "ok", "app": settings.APP_NAME}
