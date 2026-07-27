"""
Services OSINT : recherche web (Serper/Tavily) branchee reellement,
et stubs pour recherche image inversee / reconnaissance de pseudo,
a completer selon les outils choisis (Sherlock, phoneinfoga, etc.).
"""
import httpx
from loguru import logger

from app.core.config import settings

TAVILY_API_URL = "https://api.tavily.com/search"


def web_search(query: str, max_results: int = 5) -> list[dict]:
    if not settings.TAVILY_API_KEY:
        logger.info("TAVILY_API_KEY manquante.")
        return []
    try:
        resp = httpx.post(
            TAVILY_API_URL,
            json={
                "api_key": settings.TAVILY_API_KEY,
                "query": query,
                "max_results": max_results,
            },
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        return [
            {"title": r.get("title"), "url": r.get("url"), "snippet": r.get("content")}
            for r in data.get("results", [])
        ]
    except httpx.HTTPError as exc:
        logger.warning(f"Echec recherche Tavily: {exc}")
        return []


def reverse_image_search(image_url: str) -> list[dict]:
    """Stub : a brancher sur Yandex/Google Lens (pas d'API officielle
    stable -- generalement via scraping ou service tiers)."""
    raise NotImplementedError("Recherche image inversee non branchee (Yandex/Google Lens).")


def username_lookup(username: str) -> list[dict]:
    """Stub : a brancher sur Sherlock (execution en sous-processus ou lib Python)."""
    raise NotImplementedError("Lookup de pseudo non branche (Sherlock).")
