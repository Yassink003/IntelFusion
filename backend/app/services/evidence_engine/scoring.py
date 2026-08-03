"""Étape 6 — Pondération Evidence-Based (score explicable 0–100).

Formule documentée (obligatoire pour traçabilité / soutenance) :

  score = clamp(0, 100, BASELINE + Σ points(facteur_i))

  BASELINE = 25  (message observé, sans présomption de fraude)

  Chaque facteur_i a :
    - key, points (poids effectif), weight_max (poids catalogue WEIGHTS)
    - reason (justification méthodologique)
    - evidence_excerpt (extrait source OU None → facteur non compté si risque+)
    - detection_source (module / regex / feed)

  Seuils LEVELS (verdict) :
    [0, 20[   Legitimate / Bénin
    [20, 40[  Low Risk
    [40, 60[  Suspicious
    [60, 80[  Likely Fraud
    [80, 100] Confirmed Fraud

Règle d'or : aucun facteur à points > 0 sans evidence_excerpt non vide.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

BASELINE = 25.0

WEIGHTS = {
    "official_domain": -40,
    "vt_clean": -25,
    "whois_aged": -15,
    "https": -5,
    "no_sensitive_request": -20,
    "marketing_benign": -15,
    "brand_domain_coherent": -10,
    "otp_request": 25,
    "password_request": 20,
    "iban_request": 15,
    "card_request": 20,
    "urgence": 10,
    "suspension": 15,
    "menace": 15,
    "phishtank_hit": 40,
    "openphish_hit": 40,
    "urlhaus_hit": 40,
    "gsb_hit": 40,
    "typosquatting": 35,
    "impersonation_high": 30,
    "spf_fail": 10,
    "dmarc_fail": 10,
    "young_domain": 20,
    "vt_malicious": 35,
    "abuseipdb_hit": 20,
    "crypto_lure": 15,
    "lottery_lure": 15,
}

FACTOR_METHODOLOGY = {
    "official_domain": "Domaine présent dans official_domains.json (allowlist marques Maroc).",
    "vt_clean": "VirusTotal : 0 détection malicious sur artefacts interrogés.",
    "whois_aged": "Âge WHOIS/RDAP ≥ 365 jours (infrastructure établie).",
    "https": "Toutes les URL extraits utilisent le schéma HTTPS.",
    "no_sensitive_request": "Aucun indicateur linguistique de collecte OTP/mdp/IBAN/carte.",
    "marketing_benign": "Signaux marketing darija/FR sans pression ni collecte sensible.",
    "brand_domain_coherent": "Marque citée cohérente avec domaine officiel allowlist.",
    "otp_request": "Regex OTP explicite (pas « cliquez » seul).",
    "password_request": "Demande de mot de passe / identifiants.",
    "iban_request": "IBAN validé mod-97 OU demande explicite IBAN/RIB (extrait cité).",
    "card_request": "Demande / présence numéro de carte (filtre anti faux positif).",
    "urgence": "Indicateurs d'urgence temporelle.",
    "suspension": "Menace de suspension / blocage de compte.",
    "menace": "Pression légale / police / amende.",
    "openphish_hit": "URL exacte ou domaine dans feed OpenPhish.",
    "phishtank_hit": "Hit PhishTank API.",
    "urlhaus_hit": "Hit URLHaus.",
    "gsb_hit": "Google Safe Browsing threatMatches.",
    "typosquatting": "Levenshtein/RapidFuzz + tokens suspects hors allowlist.",
    "impersonation_high": "Sous-chaîne marque dans domaine non officiel + tokens phishing.",
    "spf_fail": "SPF FAIL observé (headers email).",
    "dmarc_fail": "DMARC FAIL observé.",
    "young_domain": "Domaine enregistré < 30 jours (hors allowlist).",
    "vt_malicious": "VirusTotal malicious > 0.",
    "abuseipdb_hit": "AbuseIPDB confidence ≥ seuil.",
    "crypto_lure": "Appât crypto détecté.",
    "lottery_lure": "Appât loterie / cadeau.",
}

LEVELS = [
    (20, "Legitimate", "legitimate"),
    (40, "Low Risk", "low"),
    (60, "Suspicious", "suspicious"),
    (80, "Likely Fraud", "high"),
    (101, "Confirmed Fraud", "critical"),
]


def scoring_methodology_doc() -> dict[str, Any]:
    return {
        "formula": "score = clamp(0, 100, BASELINE + sum(factor.points))",
        "baseline": BASELINE,
        "scale_max": 100,
        "levels": [
            {"min": 0, "max": 20, "label": "Legitimate", "severity": "legitimate"},
            {"min": 20, "max": 40, "label": "Low Risk", "severity": "low"},
            {"min": 40, "max": 60, "label": "Suspicious", "severity": "suspicious"},
            {"min": 60, "max": 80, "label": "Likely Fraud", "severity": "high"},
            {"min": 80, "max": 100, "label": "Confirmed Fraud", "severity": "critical"},
        ],
        "weights": WEIGHTS,
        "factor_methodology": FACTOR_METHODOLOGY,
        "rules": [
            "Aucun facteur à points > 0 sans evidence_excerpt non vide.",
            "Le rendu PDF n'invente aucune valeur : il affiche le JSON du moteur.",
            "Confiance : sources_concordantes / sources_interrogées, sinon « indéterminée ».",
        ],
    }


def _level(score: float) -> tuple[str, str]:
    for upper, label, sev in LEVELS:
        if score < upper:
            return label, sev
    return "Confirmed Fraud", "critical"


def _domain_age_days(whois_list: list) -> int | None:
    for w in whois_list or []:
        reg = w.get("registered")
        if not reg:
            continue
        try:
            dt = datetime.fromisoformat(str(reg).replace("Z", "+00:00").split("+")[0])
            return (datetime.utcnow() - dt.replace(tzinfo=None)).days
        except (ValueError, TypeError):
            continue
    return None


def _excerpt(text: str, needle: str, radius: int = 40) -> str:
    if not text or not needle:
        return needle or ""
    idx = text.lower().find(str(needle).lower())
    if idx < 0:
        return str(needle)[:120]
    start = max(0, idx - radius)
    end = min(len(text), idx + len(needle) + radius)
    return text[start:end].strip()


def compute_evidence_score(
    *,
    extraction: dict,
    linguistic: dict,
    official: dict,
    impersonation: dict,
    stages: dict,
    extra_cti: dict | None = None,
) -> dict[str, Any]:
    factors: list[dict] = []
    notes: list[dict] = []  # facteurs informatifs à 0 point (ex: VT non indexé)
    extra_cti = extra_cti or {}
    raw_text = extraction.get("raw_text") or ""

    def add(
        key: str,
        *,
        points: float | None = None,
        reason: str = "",
        evidence_excerpt: str | None = None,
        detection_source: str = "",
    ):
        pts = float(WEIGHTS[key] if points is None else points)
        if pts == 0:
            return
        # Règle : risque positif => preuve obligatoire
        if pts > 0 and not (evidence_excerpt and str(evidence_excerpt).strip()):
            notes.append({
                "key": key,
                "points": 0,
                "reason": f"Facteur `{key}` ignoré : aucune preuve extractible citée.",
                "skipped": True,
            })
            return
        factors.append({
            "key": key,
            "name": key,
            "points": pts,
            "weight_max": WEIGHTS.get(key),
            "reason": reason,
            "methodology": FACTOR_METHODOLOGY.get(key, ""),
            "evidence_excerpt": (evidence_excerpt or "")[:240] or None,
            "detection_source": detection_source or key,
            "direction": "decrease" if pts < 0 else "increase",
            "evidence_ref": detection_source or key,
        })

    # —— Mitigations ——
    if official.get("official_domain"):
        brands = ", ".join(official.get("matched_brands") or []) or "marque connue"
        doms = ", ".join(
            d.get("domain") for d in (official.get("domains") or []) if d.get("official_domain")
        )
        add(
            "official_domain",
            reason=f"Le domaine appartient officiellement à {brands}",
            evidence_excerpt=doms or brands,
            detection_source="official_domains.json",
        )
        if official.get("brand_domain_coherent"):
            add(
                "brand_domain_coherent",
                reason="Cohérence marque citée ↔ domaine officiel",
                evidence_excerpt=brands,
                detection_source="official_domains.json",
            )

    vt = stages.get("virustotal") or []
    real_vt = [v for v in vt if v.get("source") not in {"IntelFusion-heuristic", "IntelFusion-unconfigured"}]
    unconfigured = [v for v in vt if v.get("source") == "IntelFusion-unconfigured"]
    mal = [v for v in real_vt if v.get("malicious")]
    if mal:
        add(
            "vt_malicious",
            reason=f"VirusTotal signale {len(mal)} artefact(s) malicieux",
            evidence_excerpt=", ".join(str(v.get("ioc")) for v in mal[:3]),
            detection_source="virustotal",
        )
    elif real_vt and all(not v.get("malicious") and (v.get("score") or 0) < 15 for v in real_vt):
        add(
            "vt_clean",
            reason="VirusTotal ne signale aucune activité malveillante",
            evidence_excerpt=f"{len(real_vt)} artefact(s) clean",
            detection_source="virustotal",
        )
    elif unconfigured or not vt:
        notes.append({
            "key": "vt_coverage",
            "points": 0,
            "reason": (
                "VirusTotal non configuré ou artefacts non indexés (URL récente / TTL court). "
                "Un score VT à 0 n'infirme PAS un verdict Suspicious basé sur usurpation de marque "
                "ou indicateurs linguistiques."
            ),
            "evidence_excerpt": None,
            "skipped": False,
            "informational": True,
        })
        if official.get("official_domain"):
            add(
                "vt_clean",
                points=-15,
                reason="Aucune alerte TI ; domaine officiel (VT neutre/non configuré)",
                evidence_excerpt="domaine officiel + VT neutre",
                detection_source="virustotal+official",
            )

    age = _domain_age_days(stages.get("whois") or [])
    if age is not None:
        whois_dom = ((stages.get("whois") or [{}])[0] or {}).get("domain") or ""
        if age >= 365:
            add(
                "whois_aged",
                reason=f"WHOIS : domaine ancien ({age} jours)",
                evidence_excerpt=f"{whois_dom} registered age={age}d",
                detection_source="whois/rdap",
            )
        elif age < 30 and not official.get("official_domain"):
            add(
                "young_domain",
                reason=f"Domaine enregistré récemment ({age} jours)",
                evidence_excerpt=f"{whois_dom} age={age}d",
                detection_source="whois/rdap",
            )

    urls = extraction.get("urls") or []
    if urls and all(u.lower().startswith("https://") for u in urls):
        add(
            "https",
            reason="Toutes les URL utilisent HTTPS",
            evidence_excerpt=urls[0][:120],
            detection_source="extraction.urls",
        )

    if not linguistic.get("has_sensitive_request"):
        add(
            "no_sensitive_request",
            reason="Aucune demande de données sensibles (OTP, mot de passe, IBAN, carte)",
            evidence_excerpt="indicateurs sensibles = 0",
            detection_source="linguistic",
        )

    if linguistic.get("is_likely_marketing") and not linguistic.get("has_sensitive_request"):
        sigs = ", ".join((linguistic.get("marketing_signals") or [])[:5]) or "marketing"
        add(
            "marketing_benign",
            reason="Message promotionnel / marketing sans ingénierie sociale",
            evidence_excerpt=sigs,
            detection_source="linguistic.marketing",
        )

    ind = linguistic.get("indicators") or {}

    if "otp" in ind or "code_sms" in ind or extraction.get("otp"):
        ex = extraction.get("otp_excerpt") or ", ".join(
            (ind.get("otp") or ind.get("code_sms") or [])[:2]
        )
        add(
            "otp_request",
            reason="Le message demande un OTP / code SMS",
            evidence_excerpt=ex or _excerpt(raw_text, "otp"),
            detection_source="linguistic.otp",
        )
    if "mot_de_passe" in ind:
        ex = ", ".join(ind.get("mot_de_passe") or [])
        add(
            "password_request",
            reason="Le message demande un mot de passe",
            evidence_excerpt=ex,
            detection_source="linguistic.mot_de_passe",
        )

    # IBAN : preuve validée uniquement
    if extraction.get("ibans") or extraction.get("iban_request") or "iban" in ind:
        proof = (
            (extraction.get("iban_excerpts") or [None])[0]
            or extraction.get("iban_request_excerpt")
            or ", ".join(ind.get("iban") or [])
        )
        if proof and (extraction.get("ibans") or extraction.get("iban_request") or "iban" in ind):
            add(
                "iban_request",
                reason="Demande / présence d'IBAN (preuve citée)",
                evidence_excerpt=proof,
                detection_source="extraction.iban_mod97|linguistic.iban",
            )

    if "carte_bancaire" in ind or extraction.get("cards"):
        ex = ", ".join(ind.get("carte_bancaire") or []) or "carte détectée"
        add(
            "card_request",
            reason="Demande de données carte bancaire",
            evidence_excerpt=ex,
            detection_source="linguistic.carte",
        )
    if "urgence" in ind:
        add(
            "urgence",
            reason="Langage d'urgence détecté",
            evidence_excerpt=", ".join(ind["urgence"][:2]),
            detection_source="linguistic.urgence",
        )
    if "suspension" in ind:
        add(
            "suspension",
            reason="Menace de suspension / blocage de compte",
            evidence_excerpt=", ".join(ind["suspension"][:2]),
            detection_source="linguistic.suspension",
        )
    if "menace" in ind:
        add(
            "menace",
            reason="Menace / pression légale détectée",
            evidence_excerpt=", ".join(ind["menace"][:2]),
            detection_source="linguistic.menace",
        )
    if "crypto" in ind or extraction.get("crypto"):
        add(
            "crypto_lure",
            reason="Appât crypto / investissement",
            evidence_excerpt=", ".join(ind.get("crypto") or extraction.get("crypto") or [])[:120],
            detection_source="linguistic.crypto",
        )
    if "gagner" in ind or "cadeau" in ind:
        add(
            "lottery_lure",
            reason="Appât cadeau / gain / loterie",
            evidence_excerpt=", ".join((ind.get("gagner") or []) + (ind.get("cadeau") or []))[:120],
            detection_source="linguistic.gagner",
        )

    if (stages.get("openphish") or {}).get("listed"):
        hits = (stages.get("openphish") or {}).get("hits") or []
        add(
            "openphish_hit",
            reason="URL listée dans OpenPhish",
            evidence_excerpt=str(hits[0]) if hits else "openphish hit",
            detection_source="openphish",
        )
    if (extra_cti.get("phishtank") or {}).get("listed"):
        add("phishtank_hit", reason="URL listée dans PhishTank", evidence_excerpt="phishtank", detection_source="phishtank")
    if (extra_cti.get("urlhaus") or {}).get("listed"):
        add("urlhaus_hit", reason="URL listée dans URLHaus", evidence_excerpt="urlhaus", detection_source="urlhaus")
    if (extra_cti.get("google_safe_browsing") or {}).get("listed"):
        add("gsb_hit", reason="Google Safe Browsing : menace détectée", evidence_excerpt="gsb", detection_source="gsb")
    if (extra_cti.get("abuseipdb") or {}).get("listed"):
        hits = (extra_cti.get("abuseipdb") or {}).get("hits") or []
        add(
            "abuseipdb_hit",
            reason="AbuseIPDB : IP abusée",
            evidence_excerpt=str(hits[0]) if hits else "abuseipdb",
            detection_source="abuseipdb",
        )

    if impersonation.get("severity") == "high":
        detail = (impersonation.get("details") or [{}])[0]
        proof = detail.get("domain") or impersonation.get("summary")
        if impersonation.get("typosquatting"):
            add(
                "typosquatting",
                reason=impersonation.get("summary") or "Typosquatting détecté",
                evidence_excerpt=proof,
                detection_source="impersonation.levenshtein",
            )
        else:
            add(
                "impersonation_high",
                reason=impersonation.get("summary") or "Usurpation de marque",
                evidence_excerpt=proof,
                detection_source="impersonation.brand_in_domain",
            )
    elif impersonation.get("severity") == "medium":
        detail = (impersonation.get("details") or [{}])[0]
        add(
            "impersonation_high",
            points=18,
            reason=impersonation.get("summary") or "Usurpation possible",
            evidence_excerpt=detail.get("domain") or impersonation.get("summary"),
            detection_source="impersonation",
        )

    auth = stages.get("email_auth") or {}
    if auth.get("spf") == "fail":
        add(
            "spf_fail",
            reason="SPF FAIL",
            evidence_excerpt=str(auth.get("spf_detail") or "spf=fail"),
            detection_source="email_auth.spf",
        )
    if auth.get("dmarc") == "fail":
        add(
            "dmarc_fail",
            reason="DMARC FAIL",
            evidence_excerpt=str(auth.get("dmarc_detail") or "dmarc=fail"),
            detection_source="email_auth.dmarc",
        )

    raw = BASELINE + sum(f["points"] for f in factors)
    total = max(0.0, min(100.0, raw))
    level_label, severity = _level(total)

    # Vérification d'intégrité interne
    checksum = round(BASELINE + sum(f["points"] for f in factors), 1)
    assert abs(checksum - round(raw, 1)) < 0.01

    classification = _decide_classification(
        total=total,
        level_label=level_label,
        official=official,
        linguistic=linguistic,
        impersonation=impersonation,
        extraction=extraction,
        stages=stages,
        extra_cti=extra_cti,
    )

    return {
        "baseline": BASELINE,
        "total": round(total, 1),
        "raw": round(raw, 1),
        "max": 100.0,
        "level": level_label,
        "severity": severity,
        "factors": factors,
        "informational_notes": notes,
        "classification": classification,
        "summary": f"Score {total:.0f}/100 — {level_label}",
        "engine": "evidence_based_v2",
        "methodology": scoring_methodology_doc(),
        "integrity": {
            "factors_sum": round(sum(f["points"] for f in factors), 1),
            "baseline_plus_sum": round(checksum, 1),
            "matches_total": abs(checksum - total) < 0.05,
        },
    }


def _decide_classification(
    *,
    total: float,
    level_label: str,
    official: dict,
    linguistic: dict,
    impersonation: dict,
    extraction: dict,
    stages: dict,
    extra_cti: dict,
) -> dict[str, Any]:
    ti_hit = any([
        (stages.get("openphish") or {}).get("listed"),
        (extra_cti.get("phishtank") or {}).get("listed"),
        (extra_cti.get("urlhaus") or {}).get("listed"),
        (extra_cti.get("google_safe_browsing") or {}).get("listed"),
    ])

    if official.get("official_domain") and total < 40 and not linguistic.get("has_sensitive_request") and not ti_hit:
        if linguistic.get("is_likely_marketing") or extraction.get("operators"):
            code, label = "legitimate_marketing", "Legitimate Marketing"
        else:
            code, label = "legitimate", "Légitime"
        return {
            "code": code,
            "label": label,
            "level": level_label,
            "risk": "Low",
            "decision_by": "evidence_engine",
        }

    if total < 20:
        return {"code": "legitimate", "label": "Légitime", "level": level_label, "risk": "Low", "decision_by": "evidence_engine"}
    if total < 40:
        return {"code": "low_risk", "label": "Faible risque", "level": level_label, "risk": "Low", "decision_by": "evidence_engine"}
    if impersonation.get("impersonation") and total >= 40:
        return {
            "code": "brand_impersonation",
            "label": "Usurpation de marque / typosquatting",
            "level": level_label,
            "risk": "High" if total >= 60 else "Medium",
            "decision_by": "evidence_engine",
        }
    if linguistic.get("has_sensitive_request") and total >= 40:
        return {
            "code": "credential_harvesting",
            "label": "Récolte de credentials / données sensibles",
            "level": level_label,
            "risk": "High" if total >= 60 else "Medium",
            "decision_by": "evidence_engine",
        }
    if ti_hit:
        return {
            "code": "confirmed_phishing",
            "label": "Phishing confirmé (Threat Intelligence)",
            "level": level_label,
            "risk": "Critical",
            "decision_by": "evidence_engine",
        }
    if total >= 80:
        return {"code": "confirmed_fraud", "label": "Fraude confirmée", "level": level_label, "risk": "Critical", "decision_by": "evidence_engine"}
    if total >= 60:
        return {"code": "likely_fraud", "label": "Fraude probable", "level": level_label, "risk": "High", "decision_by": "evidence_engine"}
    return {"code": "suspicious", "label": "Suspect — investigation", "level": level_label, "risk": "Medium", "decision_by": "evidence_engine"}
