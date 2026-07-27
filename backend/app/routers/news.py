from fastapi import APIRouter

from app.services.news_service import fetch_security_news

router = APIRouter(prefix="/news", tags=["news"])


@router.get("")
def list_news(limit: int = 20):
    return {"articles": fetch_security_news(limit=limit)}
