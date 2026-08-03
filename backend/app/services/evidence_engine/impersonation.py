"""Étape 5 — Détection d'usurpation marque ↔ domaine (typosquat / homoglyphes)."""
from __future__ import annotations

import re
import unicodedata
from typing import Any

from app.services.evidence_engine.official_domains import load_official_registry, _registrable

# Homoglyphes courants phishing
HOMOGLYPH_MAP = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",  # cyrillique
    "і": "i", "ј": "j", "ѕ": "s",
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t",
    "@": "a",
})


def _norm(s: str) -> str:
    s = unicodedata.normalize("NFKD", s or "")
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = s.lower().translate(HOMOGLYPH_MAP)
    return re.sub(r"[^a-z0-9]", "", s)


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            ins, delete, sub = cur[j - 1] + 1, prev[j] + 1, prev[j - 1] + (ca != cb)
            cur.append(min(ins, delete, sub))
        prev = cur
    return prev[-1]


def _ratio(a: str, b: str) -> float:
    """Similarité 0–100 (style RapidFuzz partial)."""
    if not a or not b:
        return 0.0
    try:
        from rapidfuzz import fuzz
        return float(fuzz.partial_ratio(a, b))
    except ImportError:
        dist = _levenshtein(a, b)
        return 100.0 * (1.0 - dist / max(len(a), len(b)))


SUSPICIOUS_TOKENS = re.compile(
    r"(secure|login|verify|update|account|support|otp|banking|wallet|confirm|validation|"
    r"service|portal|client|assistance|auth|signin|webmail)",
    re.I,
)

# Tokens trop courts / ambigus exclus des alias (ex: « bam »)
MIN_ALIAS_NORM_LEN = 4


def detect_impersonation(
    domains: list[str],
    brands_mentioned: list[dict],
    official: dict[str, Any],
) -> dict[str, Any]:
    """
    Compare marque citée vs domaine.
    Orange + oran.ge → cohérent
    Orange + orange-secure-login.xyz → suspect
    """
    if official.get("official_domain") and official.get("brand_domain_coherent", True):
        return {
            "impersonation": False,
            "typosquatting": False,
            "homoglyph": False,
            "severity": "none",
            "details": [],
            "summary": "Marque et domaine cohérents / domaine officiel.",
        }

    reg = load_official_registry()
    brand_aliases: list[tuple[str, str, list[str]]] = []
    for b in reg.get("brands") or []:
        aliases = [b.get("name") or ""] + list(b.get("aliases") or [])
        brand_aliases.append((b.get("id") or "", b.get("name") or "", [a for a in aliases if a]))

    # Aussi marques extraites du texte
    for bm in brands_mentioned or []:
        brand_aliases.append(("extracted", bm.get("name") or "", [bm.get("name") or ""]))

    details = []
    worst = "none"

    for domain in domains or []:
        host = (domain or "").lower().lstrip("www.")
        reg_d = _registrable(host)
        label = host.split(".")[0]
        n_host = _norm(host)
        n_label = _norm(label)

        # tokens suspects dans le domaine
        token_hit = bool(SUSPICIOUS_TOKENS.search(host))

        official_regs = {
            _registrable(d)
            for brand in (reg.get("brands") or [])
            for d in (brand.get("domains") or [])
        }
        is_official_host = reg_d in official_regs or any(
            host == d or host.endswith("." + d)
            for brand in (reg.get("brands") or [])
            for d in (brand.get("domains") or [])
        )
        if is_official_host:
            continue

        for _bid, bname, aliases in brand_aliases:
            for alias in aliases:
                n_alias = _norm(alias)
                if len(n_alias) < MIN_ALIAS_NORM_LEN:
                    continue

                dist = _levenshtein(n_label, n_alias) if len(n_label) >= 3 else 99
                ratio = _ratio(n_alias, n_host)
                # Sous-chaîne marque (ex: bankalmaghrib dans bank-al-maghrib-support.com)
                contains_brand = n_alias in n_host or n_alias in n_label

                raw_label = re.sub(r"[^a-zA-Z0-9]", "", label)
                homo = raw_label.lower() != n_label and n_alias in n_label

                suspect = False
                level = "none"
                reason = ""

                if contains_brand and (token_hit or "-" in host or host.count(".") >= 3):
                    suspect = True
                    level = "high"
                    reason = (
                        f"Marque « {bname} » présente dans le domaine non officiel « {host} » "
                        f"(similarité partial_ratio={ratio:.0f}%, token suspect={token_hit})"
                    )
                elif contains_brand and len(n_alias) >= 8:
                    # Marque longue dans un domaine tiers même sans token (usurpation évidente)
                    suspect = True
                    level = "high"
                    reason = f"Usurpation de marque « {bname} » : sous-chaîne dans « {host} »"
                elif 1 <= dist <= 2 and len(n_alias) >= 5 and ratio >= 80:
                    suspect = True
                    level = "high"
                    reason = f"Typosquatting probable de « {bname} » (Levenshtein={dist})"
                elif ratio >= 88 and token_hit:
                    suspect = True
                    level = "medium"
                    reason = f"Similarité élevée avec « {bname} » + chemin/login suspect"
                elif homo:
                    suspect = True
                    level = "high"
                    reason = f"Homoglyphes détectés imitant « {bname} »"

                if suspect:
                    details.append({
                        "domain": host,
                        "brand": bname,
                        "levenshtein": dist,
                        "similarity": round(ratio, 1),
                        "homoglyph": homo,
                        "severity": level,
                        "reason": reason,
                        "method": "levenshtein+brand_substring+tokens",
                    })
                    if level == "high":
                        worst = "high"
                    elif level == "medium" and worst != "high":
                        worst = "medium"

    return {
        "impersonation": worst != "none",
        "typosquatting": any("Typosquat" in (d.get("reason") or "") for d in details),
        "homoglyph": any(d.get("homoglyph") for d in details),
        "severity": worst,
        "details": details,
        "summary": (
            details[0]["reason"] if details
            else "Aucune usurpation détectée."
        ),
    }
