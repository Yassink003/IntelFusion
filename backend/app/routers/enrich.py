from fastapi import APIRouter
from pydantic import BaseModel

from app.services.enrichment import correlate_ioc, extract_iocs

router = APIRouter(prefix="/enrich", tags=["enrichment"])


class EnrichRequest(BaseModel):
    ioc: str


class ExtractRequest(BaseModel):
    text: str


@router.post("/ioc")
def enrich_ioc(payload: EnrichRequest):
    return correlate_ioc(payload.ioc.strip())


@router.post("/extract")
def extract(payload: ExtractRequest):
    iocs = extract_iocs(payload.text)
    return {"count": len(iocs), "iocs": iocs}
