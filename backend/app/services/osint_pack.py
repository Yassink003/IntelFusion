"""OSINT packagé : username lookup, reverse-image stub, dark web monitoring simulé."""
from __future__ import annotations

import hashlib
from datetime import datetime

import httpx
from loguru import logger

from app.core.config import settings

LEGAL_NOTICE = (
    "Cadre légal VIGIL : outils réservés à la défense, audits autorisés et investigations "
    "légitimes. Toute utilisation offensive, accès non autorisé ou consultation de marchés "
    "illicites est interdite. Les résultats dark web sont des simulations éducatives."
)

COMMON_SITES = [
    ("GitHub", "https://github.com/{u}"),
    ("GitLab", "https://gitlab.com/{u}"),
    ("Reddit", "https://www.reddit.com/user/{u}"),
    ("X/Twitter", "https://x.com/{u}"),
    ("LinkedIn", "https://www.linkedin.com/in/{u}"),
    ("HackerOne", "https://hackerone.com/{u}"),
    ("Keybase", "https://keybase.io/{u}"),
    ("Medium", "https://medium.com/@{u}"),
]


def username_lookup(username: str) -> dict:
    """Lookup type Sherlock (HEAD requests légers, timeout court)."""
    u = username.strip().lstrip("@")
    hits = []
    for name, template in COMMON_SITES:
        url = template.format(u=u)
        status = "unknown"
        try:
            resp = httpx.head(url, follow_redirects=True, timeout=4)
            if resp.status_code < 400:
                status = "found"
            elif resp.status_code == 404:
                status = "not_found"
            else:
                status = f"http_{resp.status_code}"
        except httpx.HTTPError:
            status = "error"
        hits.append({"site": name, "url": url, "status": status})
    found = [h for h in hits if h["status"] == "found"]
    return {
        "username": u,
        "found_count": len(found),
        "results": hits,
        "legal_notice": LEGAL_NOTICE,
        "tool": "vigil-sherlock-lite",
    }


def reverse_image_search(image_url: str | None = None, filename: str | None = None) -> dict:
    """
    Stub guidé : pas de scraping Google Lens (ToS).
    Retourne des pistes d'investigation + hash si fichier fourni.
    """
    digest = None
    if filename:
        digest = hashlib.sha256(filename.encode()).hexdigest()
    suggestions = [
        "Vérifier le hash du fichier sur VirusTotal",
        "Rechercher des métadonnées EXIF (outil exiftool)",
        "Comparer visuellement avec des bases malware UI phishing",
    ]
    if image_url:
        suggestions.insert(0, f"Soumettre manuellement l'URL à Yandex Images / TinEye : {image_url}")
    return {
        "status": "guided",
        "image_url": image_url,
        "filename": filename,
        "sha256_hint": digest,
        "suggestions": suggestions,
        "legal_notice": LEGAL_NOTICE,
        "note": "Reverse-image automatisé non branché (contraintes légales / ToS). Mode guidé activé.",
    }


def darkweb_monitor(query: str) -> dict:
    """
    Simulation éducative de monitoring — AUCUNE connexion à des marchés illicites.
    """
    q = query.strip().lower()
    seed = int(hashlib.md5(q.encode()).hexdigest()[:6], 16)
    mentions = [
        {
            "forum": "simulé · leak-forum-edu",
            "title": f"Mention possible liée à « {query} »",
            "snippet": "Résultat synthétique pour démonstration SOC — aucune source dark web réelle interrogée.",
            "severity": ["low", "medium", "high"][seed % 3],
            "observed_at": datetime.utcnow().isoformat() + "Z",
        },
        {
            "forum": "simulé · paste-monitor",
            "title": "Paste potentiel contenant des identifiants",
            "snippet": "Vérifier leaks publics (Have I Been Pwned, DeHashed légitimes) plutôt que marchés illégaux.",
            "severity": "medium",
            "observed_at": datetime.utcnow().isoformat() + "Z",
        },
    ]
    return {
        "query": query,
        "mode": "simulation",
        "mentions": mentions,
        "legal_notice": LEGAL_NOTICE,
        "recommendation": "Utiliser uniquement des flux légaux (HIBP, certificats, dumps publics autorisés).",
    }


def web_search_packaged(query: str) -> list[dict]:
    from app.services.osint_service import web_search
    return web_search(query)
