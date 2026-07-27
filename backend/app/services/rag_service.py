"""
Embeddings legers (hashing n-grammes) — pas de GPU / gros modele requis.
Compatible Qdrant ; dimension fixe EMBEDDING_DIM.
"""
from __future__ import annotations

import hashlib
import math
import re
import uuid
from pathlib import Path

from loguru import logger

from app.services import groq_client
from app.services import vector_store
from app.services.security_filters import screen_input

EMBEDDING_DIM = 384

SYSTEM_PROMPT = """Tu es l'assistant cybersécurité VIGIL.
Réponds en français, de façon précise et opérationnelle.
Si des EXTRAITS DOCUMENTAIRES sont fournis, base-toi dessus et cite-les
explicitement (ex: [Playbook IR], [Rapport]).
Si tu n'as pas assez d'info, dis-le clairement."""

SEED_DOCS = [
    {
        "title": "Playbook — Réponse ransomware",
        "doc_type": "playbook",
        "content": (
            "Playbook IR ransomware VIGIL. Étapes : 1) Isoler les hôtes infectés du réseau. "
            "2) Préserver les preuves (mémoire, logs EDR). 3) Identifier le strain (YARA, VT). "
            "4) Révoquer sessions et reset mots de passe admin. 5) Restaurer depuis backups immutables. "
            "6) Ne jamais payer la rançon sans validation juridique. Escalader au SOC lead sous 30 min."
        ),
    },
    {
        "title": "Playbook — Phishing ciblé",
        "doc_type": "playbook",
        "content": (
            "Playbook phishing. 1) Bloquer l'expéditeur et l'URL sur la passerelle mail. "
            "2) Retracer les clics via logs proxy. 3) Forcer MFA reset des comptes exposés. "
            "4) Chercher IOCs (domaines, hashes pièce jointe) dans OTX/VT. "
            "5) Communiquer un avis utilisateurs. SLA acknowledgement : 15 minutes."
        ),
    },
    {
        "title": "Rapport — Corrélation IOC",
        "doc_type": "report",
        "content": (
            "Méthode VIGIL de corrélation IOC : un hash, domaine ou IP est enrichi via VirusTotal, "
            "OTX AlienVault et MISP. Score de risque = sévérité source + présence multi-sources + "
            "réputation. Tags STIX : indicator, malware, attack-pattern, threat-actor. "
            "Une IP vue dans ≥2 sources déclenche une alerte high."
        ),
    },
    {
        "title": "Ticket type — Escalade expert",
        "doc_type": "ticket",
        "content": (
            "Procédure d'escalade : si le chatbot détecte un incident critique (ransomware, "
            "exfiltration, APT), créer un ticket SLA P1 (4h) et assigner un expert DFIR ou CTI. "
            "Le handoff inclut le résumé conversation, IOCs extraits et recommandations initiales."
        ),
    },
    {
        "title": "Guide OSINT responsable",
        "doc_type": "policy",
        "content": (
            "OSINT VIGIL : autorisé uniquement sur sources ouvertes légales. Interdit : accès non "
            "autorisé, marchés illicites, usurpation. Sherlock/username lookup et reverse-image "
            "sont des outils d'investigation défensive. Toute recherche dark web simulée reste "
            "dans un cadre légal et journalisée."
        ),
    },
]


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-zA-Z0-9_#.-]{2,}", text.lower())


def embed_text(text: str, dim: int = EMBEDDING_DIM) -> list[float]:
    """Embedding déterministe type feature-hashing (CPU-only)."""
    vec = [0.0] * dim
    tokens = _tokenize(text)
    if not tokens:
        tokens = ["empty"]
    for i, tok in enumerate(tokens):
        digest = hashlib.sha256(f"{tok}:{i // 8}".encode()).digest()
        idx = int.from_bytes(digest[:4], "big") % dim
        sign = 1.0 if digest[4] % 2 == 0 else -1.0
        weight = 1.0 / math.sqrt(1 + i * 0.05)
        vec[idx] += sign * weight
        # bigrammes
        if i + 1 < len(tokens):
            bi = f"{tok}_{tokens[i + 1]}"
            d2 = hashlib.sha256(bi.encode()).digest()
            idx2 = int.from_bytes(d2[:4], "big") % dim
            vec[idx2] += (1.0 if d2[4] % 2 == 0 else -1.0) * 0.6
    norm = math.sqrt(sum(x * x for x in vec)) or 1.0
    return [x / norm for x in vec]


def chunk_text(text: str, size: int = 500, overlap: int = 80) -> list[str]:
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= size:
        return [text]
    chunks = []
    start = 0
    while start < len(text):
        end = min(len(text), start + size)
        chunks.append(text[start:end])
        if end == len(text):
            break
        start = max(0, end - overlap)
    return chunks


def index_document(title: str, content: str, doc_type: str = "document", doc_id: str | None = None) -> dict:
    base_id = doc_id or str(uuid.uuid5(uuid.NAMESPACE_URL, f"{title}:{content[:80]}"))
    chunks = chunk_text(content)
    indexed = 0
    for i, chunk in enumerate(chunks):
        point_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{base_id}:{i}"))
        vector = embed_text(chunk)
        ok = vector_store.upsert_document(
            point_id,
            vector,
            {
                "title": title,
                "doc_type": doc_type,
                "text": chunk,
                "chunk": i,
                "parent_id": base_id,
            },
        )
        if ok:
            indexed += 1
    # Toujours garder une copie locale (fallback)
    vector_store.local_upsert(base_id, title, doc_type, content, embed_text(content))
    return {"doc_id": base_id, "chunks": len(chunks), "indexed": indexed}


def seed_knowledge_base() -> int:
    count = 0
    for doc in SEED_DOCS:
        try:
            index_document(doc["title"], doc["content"], doc["doc_type"])
            count += 1
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Seed RAG échoué pour {doc['title']}: {exc}")
    return count


def retrieve(query: str, top_k: int = 4) -> list[dict]:
    vector = embed_text(query)
    hits = vector_store.search(vector, top_k=top_k)
    if hits:
        return hits
    return vector_store.local_search(vector, top_k=top_k)


def answer_query(message: str) -> dict:
    security_flags = screen_input(message)
    if "prompt_injection_suspected" in security_flags:
        return {
            "answer": "Cette requête a été bloquée : tentative de prompt injection détectée.",
            "sources": [],
            "confidence": 0.0,
            "security_flags": security_flags,
        }

    sources_raw = retrieve(message, top_k=4)
    sources = []
    context_blocks = []
    for s in sources_raw:
        title = s.get("title") or "Document"
        text = s.get("text") or ""
        score = float(s.get("score") or 0)
        sources.append({
            "label": title,
            "title": title,
            "doc_type": s.get("doc_type", "document"),
            "excerpt": text[:220],
            "score": round(score, 3),
        })
        context_blocks.append(f"[{title} | {s.get('doc_type', 'doc')}]\n{text}")

    if context_blocks:
        user_prompt = (
            "EXTRAITS DOCUMENTAIRES:\n"
            + "\n\n---\n\n".join(context_blocks)
            + f"\n\nQUESTION ANALYSTE:\n{message}"
        )
        confidence = 0.88 if groq_client.is_configured() else 0.55
    else:
        user_prompt = message
        confidence = 0.65 if groq_client.is_configured() else 0.35

    answer = groq_client.chat_completion(SYSTEM_PROMPT, user_prompt)
    return {
        "answer": answer,
        "sources": sources,
        "confidence": confidence,
        "security_flags": security_flags,
    }


def ingest_file(path: str, title: str | None = None) -> dict:
    p = Path(path)
    raw = p.read_text(encoding="utf-8", errors="ignore")
    return index_document(title or p.name, raw, doc_type="upload")
