"""Étape 3 — Vérification domaines officiels (allowlist JSON)."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

DATA_PATH = Path(__file__).resolve().parents[2] / "data" / "official_domains.json"


@lru_cache(maxsize=1)
def load_official_registry() -> dict[str, Any]:
    if not DATA_PATH.exists():
        return {"brands": [], "trusted_shorteners": []}
    return json.loads(DATA_PATH.read_text(encoding="utf-8"))


def _registrable(domain: str) -> str:
    """Host → domaine enregistrable approximatif (2 labels, ou 3 pour .co.uk-like)."""
    d = (domain or "").lower().lstrip("www.")
    parts = d.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "net", "org", "gov", "ac"}:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return d


def verify_official_domains(domains: list[str], brands_mentioned: list[dict] | None = None) -> dict[str, Any]:
    """
    Pour chaque domaine : official_domain=true si dans la base.
    Diminue fortement le risque côté scoring (appelant).
    """
    reg = load_official_registry()
    domain_to_brand: dict[str, dict] = {}
    for brand in reg.get("brands") or []:
        for d in brand.get("domains") or []:
            domain_to_brand[d.lower()] = brand
            domain_to_brand[_registrable(d)] = brand

    trusted_short = {s.lower() for s in (reg.get("trusted_shorteners") or [])}

    results = []
    any_official = False
    matched_brands = []

    for domain in domains or []:
        host = (domain or "").lower().lstrip("www.")
        reg_d = _registrable(host)
        brand = domain_to_brand.get(host) or domain_to_brand.get(reg_d)
        is_official = brand is not None
        is_trusted_short = host in trusted_short or reg_d in trusted_short
        if is_official or is_trusted_short:
            any_official = True
        entry = {
            "domain": host,
            "registrable": reg_d,
            "official_domain": is_official,
            "trusted_shortener": is_trusted_short,
            "brand": (brand or {}).get("name") if brand else None,
            "brand_id": (brand or {}).get("id") if brand else None,
            "category": (brand or {}).get("category") if brand else None,
        }
        results.append(entry)
        if brand:
            matched_brands.append(brand.get("name"))

    # Cohérence marque citée ↔ domaine officiel
    brand_names = {(b.get("name") or "").lower() for b in (brands_mentioned or [])}
    coherent = False
    if any_official and brand_names:
        for r in results:
            if r.get("official_domain") and r.get("brand"):
                bn = r["brand"].lower()
                if any(bn in x or x in bn or (r.get("brand_id") or "") in x for x in brand_names):
                    coherent = True
                # Orange / Yoxo ↔ oran.ge
                if r.get("brand_id") == "orange_ma" and any(
                    k in " ".join(brand_names) for k in ("orange", "yoxo")
                ):
                    coherent = True
        if not brand_names:
            coherent = True
    elif any_official and not brand_names:
        coherent = True

    return {
        "domains": results,
        "official_domain": any_official,
        "matched_brands": list(dict.fromkeys(matched_brands)),
        "brand_domain_coherent": coherent,
        "registry_version": reg.get("version"),
    }
