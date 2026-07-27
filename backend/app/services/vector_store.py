"""
Qdrant + fallback local (SQLite/mémoire) pour le RAG.
"""
from __future__ import annotations

import math
import uuid
from typing import Any

from loguru import logger

from app.core.config import settings

EMBEDDING_DIM = 384

_client = None
_local_docs: list[dict[str, Any]] = []


def _get_client():
    global _client
    if _client is not None:
        return _client
    try:
        from qdrant_client import QdrantClient

        _client = QdrantClient(url=settings.QDRANT_URL, timeout=3, check_compatibility=False)
        # ping léger
        _client.get_collections()
        return _client
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Qdrant indisponible ({exc}) — fallback local.")
        _client = False
        return None


def ensure_collection():
    client = _get_client()
    if not client:
        return False
    from qdrant_client.models import Distance, VectorParams

    try:
        names = [c.name for c in client.get_collections().collections]
        if settings.QDRANT_COLLECTION in names:
            # Vérifie la dimension ; recrée si incompatible
            try:
                info = client.get_collection(settings.QDRANT_COLLECTION)
                size = info.config.params.vectors.size
                if size != EMBEDDING_DIM:
                    logger.warning(f"Recréation collection Qdrant (dim {size} → {EMBEDDING_DIM})")
                    client.delete_collection(settings.QDRANT_COLLECTION)
                    names.remove(settings.QDRANT_COLLECTION)
            except Exception:
                pass
        if settings.QDRANT_COLLECTION not in names:
            client.create_collection(
                collection_name=settings.QDRANT_COLLECTION,
                vectors_config=VectorParams(size=EMBEDDING_DIM, distance=Distance.COSINE),
            )
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"ensure_collection: {exc}")
        return False


def upsert_document(doc_id: str, vector: list[float], payload: dict) -> bool:
    client = _get_client()
    if not client or not ensure_collection():
        return False
    from qdrant_client.models import PointStruct

    try:
        # Qdrant accepte UUID string
        pid = doc_id if _is_uuid(doc_id) else str(uuid.uuid5(uuid.NAMESPACE_DNS, doc_id))
        # pad / trim vector
        vec = _fit_dim(vector)
        client.upsert(
            collection_name=settings.QDRANT_COLLECTION,
            points=[PointStruct(id=pid, vector=vec, payload=payload)],
        )
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"upsert Qdrant: {exc}")
        return False


def search(vector: list[float], top_k: int = 5) -> list[dict]:
    client = _get_client()
    if not client or not ensure_collection():
        return []
    try:
        vec = _fit_dim(vector)
        # qdrant-client >=1.12 : query_points ; anciens : search
        if hasattr(client, "query_points"):
            raw = client.query_points(
                collection_name=settings.QDRANT_COLLECTION,
                query=vec,
                limit=top_k,
            )
            results = getattr(raw, "points", raw) or []
        else:
            results = client.search(
                collection_name=settings.QDRANT_COLLECTION,
                query_vector=vec,
                limit=top_k,
            )
        out = []
        for r in results:
            payload = getattr(r, "payload", None) or {}
            score = getattr(r, "score", 0) or 0
            out.append({
                "title": payload.get("title"),
                "doc_type": payload.get("doc_type"),
                "text": payload.get("text"),
                "score": score,
            })
        return out
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"search Qdrant: {exc}")
        return []


def local_upsert(doc_id: str, title: str, doc_type: str, text: str, vector: list[float]):
    global _local_docs
    _local_docs = [d for d in _local_docs if d["id"] != doc_id]
    _local_docs.append({
        "id": doc_id,
        "title": title,
        "doc_type": doc_type,
        "text": text,
        "vector": _fit_dim(vector),
    })


def local_search(vector: list[float], top_k: int = 5) -> list[dict]:
    q = _fit_dim(vector)
    scored = []
    for d in _local_docs:
        scored.append({
            "title": d["title"],
            "doc_type": d["doc_type"],
            "text": d["text"][:600],
            "score": _cosine(q, d["vector"]),
        })
    scored.sort(key=lambda x: x["score"], reverse=True)
    return scored[:top_k]


def _fit_dim(vector: list[float]) -> list[float]:
    if len(vector) == EMBEDDING_DIM:
        return vector
    if len(vector) > EMBEDDING_DIM:
        return vector[:EMBEDDING_DIM]
    return vector + [0.0] * (EMBEDDING_DIM - len(vector))


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(x * x for x in b)) or 1.0
    return dot / (na * nb)


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
        return True
    except ValueError:
        return False
