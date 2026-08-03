"""
Orchestrateur Evidence-Based Fraud Engine.

Extraction → (enrichment fourni par pipeline) → Official Domain
→ Linguistic → Impersonation → Evidence Scoring → Explainability
"""
from __future__ import annotations

from typing import Any

from app.services.evidence_engine.enrichment_extra import run_extra_enrichment
from app.services.evidence_engine.explainability import build_explanation
from app.services.evidence_engine.extraction import extract_artifacts
from app.services.evidence_engine.impersonation import detect_impersonation
from app.services.evidence_engine.linguistic import analyze_language
from app.services.evidence_engine.official_domains import verify_official_domains
from app.services.evidence_engine.scoring import compute_evidence_score


def run_evidence_engine(text: str, stages: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    Exécute le moteur de décision basé sur preuves.

    `stages` doit déjà contenir whois / dns / virustotal / openphish
    si disponibles (enrichissement pipeline existant).
    """
    stages = dict(stages or {})
    extraction = extract_artifacts(text or "")
    linguistic = analyze_language(text or "")

    official = verify_official_domains(
        extraction.get("domains") or [],
        brands_mentioned=extraction.get("brands") or [],
    )

    # IPs depuis DNS si absentes de l'extraction
    ips = list(extraction.get("ips") or [])
    for d in stages.get("dns") or []:
        ips.extend(d.get("a_records") or [])
    ips = list(dict.fromkeys(ips))

    extra_cti = run_extra_enrichment(extraction.get("urls") or [], ips)
    stages["cti_extra"] = extra_cti

    impersonation = detect_impersonation(
        extraction.get("domains") or [],
        extraction.get("brands") or [],
        official,
    )

    score = compute_evidence_score(
        extraction=extraction,
        linguistic=linguistic,
        official=official,
        impersonation=impersonation,
        stages=stages,
        extra_cti=extra_cti,
    )
    explanation = build_explanation(score, linguistic, official)

    return {
        "engine": "evidence_based_v1",
        "extraction": extraction,
        "linguistic": linguistic,
        "official_domains": official,
        "impersonation": impersonation,
        "cti_extra": extra_cti,
        "score": score,
        "explanation": explanation,
        "classification": score.get("classification"),
        "decision": {
            "fraud_type": (score.get("classification") or {}).get("code"),
            "label": (score.get("classification") or {}).get("label"),
            "risk_score": score.get("total"),
            "severity": score.get("severity"),
            "level": score.get("level"),
            "verdict": explanation.get("verdict"),
            "confidence": explanation.get("confidence"),
            "decided_by": "evidence_scoring",
            "llm_role": "explanation_only",
        },
    }
