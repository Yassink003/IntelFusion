"""Tests unitaires du moteur Evidence-Based — cas Orange Yoxo (anti faux positif)."""
from __future__ import annotations

import sys
from pathlib import Path

# Allow running without pytest: python -m app.services.evidence_engine.tests_smoke
ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.services.evidence_engine.engine import run_evidence_engine

ORANGE_YOXO = (
    "3nd Yoxo, kan 3tiw 9ima l'les appels...\n"
    "https://oran.ge/3Wn9kAv"
)


def test_orange_yoxo_legitimate():
    result = run_evidence_engine(
        ORANGE_YOXO,
        stages={
            "whois": [{"domain": "oran.ge", "registered": "2015-01-01T00:00:00", "source": "rdap"}],
            "virustotal": [],
            "openphish": {"listed": False, "hits": []},
            "dns": [{"domain": "oran.ge", "a_records": ["1.2.3.4"]}],
        },
    )
    decision = result["decision"]
    score = result["score"]["total"]
    assert result["official_domains"]["official_domain"] is True, result["official_domains"]
    assert decision["fraud_type"] in {"legitimate_marketing", "legitimate", "low_risk"}, decision
    assert score < 40, score
    assert decision["confidence"]["percent"] >= 90, decision["confidence"]
    assert result["explanation"]["verdict"] == "legitimate"
    print("OK Orange Yoxo =>", decision["fraud_type"], f"score={score}", f"conf={decision['confidence']['percent']}%")
    for d in result["explanation"]["score_decreases"]:
        print("  ", d["signed"], d["reason"].encode("ascii", "replace").decode("ascii"))


def test_typosquat_orange_suspect():
    msg = "Orange: votre compte sera suspendu, entrez votre mot de passe https://orange-secure-login.xyz/auth"
    result = run_evidence_engine(msg, stages={"openphish": {"listed": False, "hits": []}, "virustotal": [], "whois": []})
    assert result["score"]["total"] >= 40, result["score"]
    assert result["decision"]["fraud_type"] not in {"legitimate_marketing", "legitimate"}
    print("OK typosquat =>", result["decision"]["fraud_type"], result["score"]["total"])


if __name__ == "__main__":
    test_orange_yoxo_legitimate()
    test_typosquat_orange_suspect()
    print("ALL PASSED")
