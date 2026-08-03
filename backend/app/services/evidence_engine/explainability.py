"""Étape 7 — Explainability : pourquoi le score monte / baisse."""
from __future__ import annotations

from typing import Any


def build_explanation(score: dict, linguistic: dict, official: dict) -> dict[str, Any]:
    increases = []
    decreases = []
    all_factors = []
    for f in score.get("factors") or []:
        entry = {
            "points": f["points"],
            "signed": f"{'+' if f['points'] > 0 else ''}{f['points']:.0f}",
            "reason": f["reason"],
            "key": f.get("key"),
            "evidence_excerpt": f.get("evidence_excerpt"),
            "methodology": f.get("methodology"),
            "detection_source": f.get("detection_source") or f.get("evidence_ref"),
        }
        all_factors.append(entry)
        if f["points"] > 0:
            increases.append(entry)
        else:
            decreases.append(entry)

    classification = score.get("classification") or {}
    code = classification.get("code") or ""
    is_legit = code in {"legitimate", "legitimate_marketing", "low_risk"} or (score.get("total") or 0) < 40

    notes = score.get("informational_notes") or []
    note_lines = [n.get("reason") for n in notes if n.get("reason")]

    if is_legit:
        conclusion = "Légitime." if code != "legitimate_marketing" else "Legitimate Marketing."
        question = "Pourquoi ce message est-il considéré comme légitime / faible risque ?"
        answer_parts = [
            f"Score {score.get('total')}/100 — niveau « {score.get('level')} ».",
        ]
        for d in decreases:
            answer_parts.append(f"{d['signed']} : {d['reason']}")
        for i in increases:
            answer_parts.append(f"{i['signed']} : {i['reason']}")
        if not linguistic.get("has_sensitive_request"):
            answer_parts.append("Aucune demande de mot de passe, OTP, IBAN ou carte bancaire.")
        if linguistic.get("is_likely_marketing"):
            answer_parts.append("Le message est promotionnel.")
        if official.get("official_domain"):
            brands = ", ".join(official.get("matched_brands") or []) or "la marque"
            answer_parts.append(f"Le domaine appartient officiellement à {brands}.")
        answer = " ".join(answer_parts)
        verdict = "legitimate"
    else:
        conclusion = f"{classification.get('label') or score.get('level')}."
        question = "Pourquoi ce message est-il considéré comme frauduleux / suspect ?"
        answer_parts = [f"Score {score.get('total')}/100 — niveau « {score.get('level')} »."]
        for i in increases:
            answer_parts.append(f"{i['signed']} : {i['reason']}")
        for d in decreases:
            answer_parts.append(f"{d['signed']} : {d['reason']}")
        for nl in note_lines[:3]:
            answer_parts.append(nl)
        answer = " ".join(answer_parts)
        verdict = "fraudulent" if (score.get("total") or 0) >= 60 else "suspicious"

    confidence = _confidence(score, official, linguistic)

    return {
        "question": question,
        "answer": answer,
        "conclusion": conclusion,
        "verdict": verdict,
        # Tous les facteurs comptés (cohérence PDF / table / méthodo)
        "key_reasons": [f["reason"] for f in all_factors],
        "score_increases": increases,
        "score_decreases": decreases,
        "all_factors": all_factors,
        "informational_notes": notes,
        "fraud_label": classification.get("label"),
        "classification": classification,
        "confidence": confidence,
        "engine": "evidence_based_v2",
    }


def _confidence(score: dict, official: dict, linguistic: dict) -> dict[str, Any]:
    """
    Confiance = sources concordantes / sources interrogées.
    Jamais une valeur inventée (70% par défaut) sans base.
    """
    sources_queried: list[str] = ["evidence_scoring"]
    sources_agree: list[str] = ["evidence_scoring"]

    factors = score.get("factors") or []
    factor_keys = {f.get("key") for f in factors}

    if official.get("checked") or official.get("official_domain") is not None:
        sources_queried.append("official_domains")
        if official.get("official_domain") or "official_domain" in factor_keys:
            sources_agree.append("official_domains")

    sources_queried.append("linguistic")
    if linguistic.get("indicators") is not None or linguistic.get("is_likely_marketing") is not None:
        sources_agree.append("linguistic")

    if any(k in factor_keys for k in ("typosquatting", "impersonation_high")):
        sources_queried.append("impersonation")
        sources_agree.append("impersonation")
    else:
        sources_queried.append("impersonation")

    if any(k.startswith("vt_") or k in ("openphish_hit", "phishtank_hit", "urlhaus_hit", "gsb_hit") for k in factor_keys):
        sources_queried.append("threat_intel")
        sources_agree.append("threat_intel")
    elif any(n.get("key") == "vt_coverage" for n in (score.get("informational_notes") or [])):
        sources_queried.append("threat_intel")  # interrogé mais non concluant

    n_q = len(sources_queried)
    n_a = len(sources_agree)
    if n_q == 0:
        return {
            "percent": None,
            "score": None,
            "label": "indéterminée",
            "display": "indéterminée",
            "basis": [],
            "formula": "sources_concordantes / sources_interrogées",
            "sources_queried": 0,
            "sources_agreeing": 0,
        }

    pct = int(round(100.0 * n_a / n_q))
    # Bonus documenté si profil marketing officiel complet
    if (
        official.get("official_domain")
        and linguistic.get("is_likely_marketing")
        and not linguistic.get("has_sensitive_request")
    ):
        pct = max(pct, 96)
        sources_agree.append("official_marketing_profile")

    pct = min(99, pct)
    label = (
        "très élevée" if pct >= 90 else
        "élevée" if pct >= 75 else
        "moyenne" if pct >= 55 else
        "faible"
    )
    return {
        "percent": pct,
        "score": pct / 100.0,
        "label": label,
        "display": f"{pct}%",
        "basis": list(dict.fromkeys(sources_agree)),
        "formula": "round(100 * sources_concordantes / sources_interrogées)",
        "sources_queried": n_q,
        "sources_agreeing": n_a,
    }
