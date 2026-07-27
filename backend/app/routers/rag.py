from fastapi import APIRouter, File, UploadFile
from pydantic import BaseModel

from app.services import rag_service

router = APIRouter(prefix="/rag", tags=["rag"])


class IndexRequest(BaseModel):
    title: str
    content: str
    doc_type: str = "document"


@router.post("/index")
def index_text(payload: IndexRequest):
    result = rag_service.index_document(payload.title, payload.content, payload.doc_type)
    return {"status": "ok", **result}


@router.post("/upload")
async def upload_doc(file: UploadFile = File(...)):
    raw = (await file.read()).decode("utf-8", errors="ignore")
    result = rag_service.index_document(file.filename or "upload", raw, "upload")
    return {"status": "ok", **result}


@router.get("/seed")
def seed():
    n = rag_service.seed_knowledge_base()
    return {"seeded": n}
