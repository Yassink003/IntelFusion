"""
Evidence-Based Fraud Engine — IntelFusion CFI.

Architecture:
  Extraction → Enrichment → Official Domain Verification
  → Fraud Rules → Evidence Scoring → LLM Explanation → Report

Le LLM n'établit JAMAIS la décision finale ; il explique le score.
"""
from __future__ import annotations

from app.services.evidence_engine.engine import run_evidence_engine

__all__ = ["run_evidence_engine"]
