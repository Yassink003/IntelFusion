from fastapi import APIRouter

from app.schemas.chat import ChatRequest, ChatResponse
from app.services.rag_service import answer_query

router = APIRouter(prefix="/chatbot", tags=["chatbot"])


@router.post("/query", response_model=ChatResponse)
def query_chatbot(payload: ChatRequest):
    forced = None if (payload.mode or "auto") == "auto" else payload.mode
    result = answer_query(payload.message, mode=forced)
    return ChatResponse(**result)
