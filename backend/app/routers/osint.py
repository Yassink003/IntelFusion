from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.services.osint_pack import (
    LEGAL_NOTICE,
    darkweb_monitor,
    reverse_image_search,
    username_lookup,
)
from app.services.osint_service import web_search

router = APIRouter(prefix="/osint", tags=["osint"])


class SearchRequest(BaseModel):
    query: str


class UsernameRequest(BaseModel):
    username: str


class ImageRequest(BaseModel):
    image_url: str | None = None
    filename: str | None = None


class DarkwebRequest(BaseModel):
    query: str
    acknowledge_legal: bool = False


@router.get("/legal")
def legal():
    return {"notice": LEGAL_NOTICE}


@router.post("/search")
def search(payload: SearchRequest):
    results = web_search(payload.query)
    if not results:
        raise HTTPException(
            status_code=503,
            detail="Aucun résultat — vérifie TAVILY_API_KEY dans .env.",
        )
    return {"results": results, "legal_notice": LEGAL_NOTICE}


@router.post("/username")
def sherlock_lookup(payload: UsernameRequest):
    return username_lookup(payload.username)


@router.post("/reverse-image")
def reverse_image(payload: ImageRequest):
    return reverse_image_search(image_url=payload.image_url, filename=payload.filename)


@router.post("/darkweb")
def darkweb(payload: DarkwebRequest):
    if not payload.acknowledge_legal:
        raise HTTPException(
            status_code=400,
            detail="Vous devez accepter le cadre légal (acknowledge_legal=true).",
        )
    return darkweb_monitor(payload.query)
