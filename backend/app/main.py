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
from app.routers import auth, chatbot, cfi, cti, dashboard, knowledge, morocco, news, rag, threat_map
from app.services.cti_collector import collect_all
from app.services import rag_service
from app.services.morocco_scheduler import start_morocco_scheduler, stop_morocco_scheduler
from app.services.threat_map.engine import engine as threat_map_engine

from app.models import chat as _chat  # noqa: F401
from app.models import cfi as _cfi  # noqa: F401
from app.models import threat as _threat  # noqa: F401
from app.models import user as _user  # noqa: F401
from app.models import alert as _alert  # noqa: F401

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
app.include_router(dashboard.router)
app.include_router(news.router)
app.include_router(rag.router)
app.include_router(cfi.router)
app.include_router(knowledge.router)
app.include_router(threat_map.router)
app.include_router(morocco.router)


def _migrate_columns():
    alters = [
        ("threat_events", "asset", "TEXT"),
        ("threat_events", "stix_labels", "TEXT"),
    ]
    with engine.begin() as conn:
        for table, col, typ in alters:
            try:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {typ}"))
            except Exception:
                pass


def _seed_demo_user(db: Session) -> None:
    email = "admin@intelfusion.local"
    if db.query(User).filter(User.email == email).first():
        return
    db.add(User(
        email=email,
        hashed_password=hash_password("fusion123"),
        full_name="Admin IntelFusion",
        is_admin=True,
    ))
    db.commit()
    logger.info("Compte demo: admin@intelfusion.local / fusion123")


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
    logger.info(f"CTI seed: {db.query(ThreatEvent).count()} evenements")


@app.on_event("startup")
async def on_startup():
    if settings.DATABASE_URL.startswith("sqlite"):
        Path("data").mkdir(exist_ok=True)
    Base.metadata.create_all(bind=engine)
    _migrate_columns()
    db = SessionLocal()
    try:
        _seed_demo_user(db)
        _seed_threats(db)
    finally:
        db.close()
    try:
        n = rag_service.seed_knowledge_base()
        logger.info(f"RAG seed: {n} documents")
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"RAG seed skip: {exc}")
    try:
        await threat_map_engine.start()
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Threat Map engine skip: {exc}")
    try:
        start_morocco_scheduler()
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Maroc NT scheduler skip: {exc}")


@app.on_event("shutdown")
async def on_shutdown():
    try:
        await threat_map_engine.stop()
    except Exception:  # noqa: BLE001
        pass
    try:
        stop_morocco_scheduler()
    except Exception:  # noqa: BLE001
        pass


@app.get("/health")
def health():
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "modules": [
            "dashboard", "cti", "cfi", "graph", "analyst",
            "workspace", "threat-map", "morocco-nt",
        ],
    }
