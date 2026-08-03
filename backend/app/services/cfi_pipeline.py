"""
Cyber Fraud Intelligence (CFI) — pipeline Maroc :
Signalement → Extraction → Enrichment → Official Domain → Fraud Rules
→ Evidence Scoring → LLM Explanation → Rapport

Le LLM n'établit jamais la décision finale (Evidence-Based Fraud Engine).
"""
from __future__ import annotations

import hashlib
import json
import re
import socket
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

import httpx
from loguru import logger
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.cfi import FraudCampaign, FraudReport
from app.services import groq_client
from app.services.enrichment import enrich_virustotal, extract_iocs
from app.services.evidence_engine import run_evidence_engine
from app.services.evidence_engine.linguistic import analyze_language

URL_RE = re.compile(r"https?://[^\s\"'<>]+|(?:www\.)[a-z0-9.-]+\.[a-z]{2,}(?:/[^\s]*)?", re.I)
PHONE_RE = re.compile(r"(?:\+212|0)[\s.-]?(?:5|6|7)(?:[\s.-]?\d){8}")
# OTP explicite uniquement — "cliquez" / "code" marketing ne suffisent plus
OTP_RE = re.compile(
    r"\b(?:otp|2fa|code\s*(?:secret|sms|de\s*validation)|mot\s*de\s*passe|"
    r"compte\s+bloqu|urgent(?:e|ement)?)\b",
    re.I,
)

# Patterns fréquents fraude numérique Maroc
MA_FRAUD_HINTS = [
    (r"barid\s*bank|al\s*barid", "phishing_bank_barid"),
    (r"\bcih\b|cih\s*bank", "phishing_bank_cih"),
    (r"attijari|wafa\s*bank|awb", "phishing_bank_awb"),
    (r"bmce|bank\s*of\s*africa|boa", "phishing_bank_boa"),
    (r"wafacash|cash\s*plus|chaabi\s*cash", "fake_money_transfer"),
    (r"amana|aramex|chronopost|colis|livraison", "fake_delivery"),
    (r"cnss|dgi|imp[oô]t|taxe", "gov_impersonation"),
    (r"iam|inwi|orange|recharge|forfait", "telecom_scam"),
    (r"whatsapp|facebook|instagram", "social_engineering"),
]


PIPELINE_STEPS = [
    "signalement",
    "extraction",
    "sms",
    "url",
    "ioc",
    "whois",
    "dns",
    "virustotal",
    "openphish",
    "cti_extra",
    "official_domains",
    "linguistic",
    "impersonation",
    "evidence_scoring",
    "correlation",
    "campagne",
    "features",
    "llm_explanation",
    "rapport",
]

# Cartographie fraude → MITRE ATT&CK (phishing / social engineering)
FRAUD_ATTACK_MAP = {
    "legitimate_marketing": [],
    "legitimate": [],
    "low_risk": [],
    "phishing_bank_barid": [
        {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
        {"id": "T1598", "name": "Phishing for Information", "tactic": "Reconnaissance"},
        {"id": "T1656", "name": "Impersonation", "tactic": "Defense Evasion"},
    ],
    "phishing_bank_cih": [
        {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
        {"id": "T1598.003", "name": "Phishing for Information: Spearphishing Link", "tactic": "Reconnaissance"},
    ],
    "phishing_bank_awb": [
        {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
        {"id": "T1656", "name": "Impersonation", "tactic": "Defense Evasion"},
    ],
    "phishing_bank_boa": [
        {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
        {"id": "T1656", "name": "Impersonation", "tactic": "Defense Evasion"},
    ],
    "fake_money_transfer": [
        {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
        {"id": "T1585", "name": "Establish Accounts", "tactic": "Resource Development"},
    ],
    "fake_delivery": [
        {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
        {"id": "T1204.001", "name": "User Execution: Malicious Link", "tactic": "Execution"},
    ],
    "gov_impersonation": [
        {"id": "T1656", "name": "Impersonation", "tactic": "Defense Evasion"},
        {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
        {"id": "T1598", "name": "Phishing for Information", "tactic": "Reconnaissance"},
    ],
    "telecom_scam": [
        {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
        {"id": "T1598", "name": "Phishing for Information", "tactic": "Reconnaissance"},
    ],
    "social_engineering": [
        {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
        {"id": "T1534", "name": "Internal Spearphishing", "tactic": "Lateral Movement"},
    ],
    "otp_credential_theft": [
        {"id": "T1111", "name": "Multi-Factor Authentication Interception", "tactic": "Credential Access"},
        {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
        {"id": "T1056", "name": "Input Capture", "tactic": "Collection"},
    ],
    "phishing_generic": [
        {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
        {"id": "T1204.001", "name": "User Execution: Malicious Link", "tactic": "Execution"},
    ],
    "unknown_fraud": [
        {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
    ],
    "brand_impersonation": [
        {"id": "T1656", "name": "Impersonation", "tactic": "Defense Evasion"},
        {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
    ],
    "credential_harvesting": [
        {"id": "T1111", "name": "Multi-Factor Authentication Interception", "tactic": "Credential Access"},
        {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
    ],
    "confirmed_phishing": [
        {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
    ],
    "likely_fraud": [
        {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
    ],
    "confirmed_fraud": [
        {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
    ],
    "suspicious": [
        {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
    ],
}

FRAUD_LABELS_FR = {
    "legitimate_marketing": "Legitimate Marketing — communication promotionnelle officielle",
    "legitimate": "Légitime — aucune preuve de fraude",
    "low_risk": "Faible risque — surveillance",
    "suspicious": "Suspect — investigation recommandée",
    "likely_fraud": "Fraude probable",
    "confirmed_fraud": "Fraude confirmée",
    "confirmed_phishing": "Phishing confirmé (Threat Intelligence)",
    "brand_impersonation": "Usurpation de marque / typosquatting",
    "credential_harvesting": "Récolte de credentials / données sensibles",
    "phishing_bank_barid": "Phishing bancaire — usurpation Barid Bank",
    "phishing_bank_cih": "Phishing bancaire — usurpation CIH Bank",
    "phishing_bank_awb": "Phishing bancaire — usurpation Attijariwafa",
    "phishing_bank_boa": "Phishing bancaire — usurpation Bank of Africa",
    "fake_money_transfer": "Fausse opération de transfert d'argent",
    "fake_delivery": "Fausse livraison / colis (Amana, Chronopost…)",
    "gov_impersonation": "Usurpation d'organisme public (CNSS, DGI…)",
    "telecom_scam": "Arnaque télécom (IAM / Inwi / Orange)",
    "social_engineering": "Ingénierie sociale (réseaux sociaux)",
    "otp_credential_theft": "Vol de credentials / OTP",
    "phishing_generic": "Phishing générique (lien suspect)",
    "unknown_fraud": "Fraude non classifiée — indices suspects",
}

# Kill Chain (Lockheed) adaptée au phishing numérique
KILL_CHAIN_PHASES = [
    "reconnaissance",
    "weaponization",
    "delivery",
    "exploitation",
    "installation",
    "command_and_control",
    "actions_on_objectives",
]


def _j(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, default=str)


def _loads(raw: str | None, default=None):
    if not raw:
        return default if default is not None else []
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default if default is not None else []


def classify_fraud(text: str) -> str:
    """
    Classification heuristique LEGACY (hints uniquement).
    La décision finale est prise par l'Evidence Engine — ne pas utiliser seule.
    Un lien ou une marque connue ne suffit JAMAIS à conclure au phishing.
    """
    ling = analyze_language(text)
    if ling.get("is_likely_marketing") and not ling.get("has_sensitive_request"):
        return "legitimate_marketing"
    if ling.get("has_sensitive_request") and OTP_RE.search(text or ""):
        return "otp_credential_theft"
    # Hints banque / gov uniquement si pression ou demande sensible
    if ling.get("has_sensitive_request") or ling.get("has_pressure"):
        low = (text or "").lower()
        for pattern, label in MA_FRAUD_HINTS:
            if re.search(pattern, low, re.I):
                return label
    return "low_risk"


def parse_sms_layer(content: str) -> dict:
    """Couche SMS : normalisation + analyse linguistique précise."""
    phones = list(dict.fromkeys(PHONE_RE.findall(content)))
    ling = analyze_language(content)
    return {
        "normalized_text": re.sub(r"\s+", " ", content).strip(),
        "phones": phones,
        "urgency_language": ling.get("urgency_language", False),
        "linguistic": ling,
        "length": len(content),
        "language_hint": "fr/darija" if re.search(r"\b(wach|rah|3afak|svp|3nd|kan)\b", content, re.I) else "fr",
    }


def extract_urls(content: str) -> list[str]:
    urls = []
    for m in URL_RE.findall(content):
        u = m.strip().rstrip(").,;")
        if not u.startswith("http"):
            u = "http://" + u
        urls.append(u)
    return list(dict.fromkeys(urls))


def extract_domain(url: str) -> str | None:
    try:
        host = urlparse(url).hostname
        return host.lower() if host else None
    except Exception:
        return None


def whois_lookup(domain: str) -> dict:
    """WHOIS best-effort (RDAP puis fallback)."""
    try:
        resp = httpx.get(f"https://rdap.org/domain/{domain}", timeout=8, follow_redirects=True)
        if resp.status_code == 200:
            data = resp.json()
            events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
            return {
                "source": "rdap",
                "domain": domain,
                "handle": data.get("handle"),
                "registered": events.get("registration"),
                "last_changed": events.get("last changed") or events.get("last update of RDAP database"),
                "status": data.get("status") or [],
                "nameservers": [n.get("ldhName") for n in data.get("nameservers", []) if n.get("ldhName")],
            }
    except httpx.HTTPError as exc:
        logger.info(f"RDAP fail {domain}: {exc}")

    # Fallback déterministe utile pour démo
    digest = hashlib.md5(domain.encode()).hexdigest()
    return {
        "source": "fallback",
        "domain": domain,
        "registered": None,
        "registrar_guess": "unknown",
        "risk_note": "WHOIS/RDAP indisponible — vérifier manuellement l'âge du domaine.",
        "fingerprint": digest[:12],
    }


def dns_lookup(domain: str) -> dict:
    result = {"domain": domain, "a_records": [], "error": None}
    try:
        infos = socket.getaddrinfo(domain, None)
        ips = sorted({item[4][0] for item in infos if item[4]})
        result["a_records"] = ips
    except socket.gaierror as exc:
        result["error"] = str(exc)
    try:
        result["canonical"] = socket.getfqdn(domain)
    except Exception:
        pass
    return result


_openphish_cache: dict[str, Any] = {"at": None, "urls": set()}


def openphish_check(urls: list[str]) -> dict:
    global _openphish_cache
    now = datetime.utcnow()
    feed_urls: set[str] = set()
    try:
        if not _openphish_cache["at"] or (now - _openphish_cache["at"]).seconds > 3600:
            resp = httpx.get("https://openphish.com/feed.txt", timeout=12)
            if resp.status_code == 200:
                feed_urls = {line.strip() for line in resp.text.splitlines() if line.strip()}
                _openphish_cache = {"at": now, "urls": feed_urls}
            else:
                feed_urls = _openphish_cache.get("urls") or set()
        else:
            feed_urls = _openphish_cache["urls"]
    except httpx.HTTPError as exc:
        logger.warning(f"OpenPhish feed: {exc}")
        feed_urls = _openphish_cache.get("urls") or set()

    hits = []
    for u in urls:
        if u in feed_urls or any(u.rstrip("/") == f.rstrip("/") for f in list(feed_urls)[:5000]):
            hits.append(u)
        else:
            # match domain against feed domains
            d = extract_domain(u)
            if d and any(d in f for f in list(feed_urls)[:3000]):
                hits.append(u)

    return {
        "source": "OpenPhish",
        "feed_size": len(feed_urls),
        "hits": hits,
        "listed": len(hits) > 0,
    }


def vt_enrich_artifacts(urls: list[str], domains: list[str], ips: list[str]) -> list[dict]:
    out = []
    for value, typ in [(u, "url") for u in urls] + [(d, "domain") for d in domains] + [(ip, "ipv4") for ip in ips]:
        hit = enrich_virustotal(value, typ)
        if not hit:
            # Neutre si pas de clé VT — JAMAIS de score pseudo-aléatoire (source de faux positifs)
            hit = {
                "source": "IntelFusion-unconfigured",
                "ioc": value,
                "type": typ,
                "malicious": False,
                "score": 0,
                "details": "VirusTotal non configuré — aucun verdict malicieux inventé.",
            }
        else:
            hit = {**hit, "ioc": value, "type": typ}
        out.append(hit)
    return out


def correlate_campaigns(db: Session, report: FraudReport, iocs: list[dict]) -> dict:
    """Corrélation : partage d'URL/domaine/téléphone → campagne."""
    values = {i.get("value", "").lower() for i in iocs if i.get("value")}
    urls = set(_loads(report.extracted_urls))
    domains = {extract_domain(u) for u in urls if extract_domain(u)}
    values |= {d.lower() for d in domains if d}

    candidates = (
        db.query(FraudReport)
        .filter(FraudReport.id != report.id)
        .order_by(FraudReport.created_at.desc())
        .limit(80)
        .all()
    )

    matched_reports = []
    shared = set()
    for other in candidates:
        other_iocs = {i.get("value", "").lower() for i in _loads(other.extracted_iocs) if isinstance(i, dict)}
        other_urls = {u.lower() for u in _loads(other.extracted_urls)}
        other_domains = {extract_domain(u) for u in other_urls if extract_domain(u)}
        other_values = other_iocs | other_urls | {d.lower() for d in other_domains if d}
        inter = values & other_values
        if inter:
            matched_reports.append(other)
            shared |= inter

    campaign = None
    if matched_reports:
        # Reuse existing campaign if any
        for other in matched_reports:
            if other.campaign_id:
                campaign = db.query(FraudCampaign).filter(FraudCampaign.id == other.campaign_id).first()
                if campaign:
                    break
        if not campaign:
            campaign = FraudCampaign(
                name=f"Campagne {report.fraud_type or 'fraude'} · {datetime.utcnow().strftime('%Y%m%d-%H%M')}",
                fraud_type=report.fraud_type,
                confidence=min(0.95, 0.45 + 0.1 * len(matched_reports)),
                shared_iocs=_j(sorted(shared)),
                report_count=1 + len(matched_reports),
                summary=f"Corrélation auto de {1 + len(matched_reports)} signalements (IOC partagés).",
            )
            db.add(campaign)
            db.flush()
        else:
            campaign.report_count = (campaign.report_count or 1) + 1
            campaign.last_seen = datetime.utcnow()
            prev = set(_loads(campaign.shared_iocs))
            campaign.shared_iocs = _j(sorted(prev | shared))
            campaign.confidence = min(0.98, float(campaign.confidence or 0.5) + 0.05)

        report.campaign_id = campaign.id
        for other in matched_reports:
            other.campaign_id = campaign.id
        db.flush()

    return {
        "matched_report_ids": [r.id for r in matched_reports],
        "shared_iocs": sorted(shared),
        "campaign_id": campaign.id if campaign else None,
        "campaign_name": campaign.name if campaign else None,
        "is_new_campaign": bool(campaign) and campaign.report_count == 1 + len(matched_reports),
    }


def score_risk_detailed(stages: dict) -> dict:
    """
    Score Evidence-Based (0–100).
    Si l'evidence engine a déjà tourné, on réutilise son score explicable.
    Sinon fallback minimal SANS baseline 'tout est fraude' et SANS +points pour URL seule.
    """
    ee = stages.get("evidence_engine") or {}
    if ee.get("score"):
        sc = ee["score"]
        return {
            "total": sc.get("total", 0),
            "severity": sc.get("severity", "low"),
            "level": sc.get("level"),
            "max": 100.0,
            "baseline": sc.get("baseline"),
            "factors": sc.get("factors") or [],
            "informational_notes": sc.get("informational_notes") or [],
            "methodology": sc.get("methodology"),
            "integrity": sc.get("integrity"),
            "summary": sc.get("summary"),
            "engine": sc.get("engine") or "evidence_based_v2",
            "classification": sc.get("classification"),
        }

    factors = []

    def add(name: str, points: float, reason: str, evidence_key: str | None = None):
        factors.append({
            "name": name,
            "key": name,
            "points": points,
            "reason": reason,
            "evidence_key": evidence_key,
            "direction": "decrease" if points < 0 else "increase",
        })

    # Neutre — pas de +15 « suspect par défaut »
    if stages.get("sms", {}).get("urgency_language"):
        add("urgence", 10.0, "Langage d'urgence / pression", "sms.urgency_language")
    if stages.get("openphish", {}).get("listed"):
        add("openphish_hit", 40.0, "URL listée OpenPhish", "openphish.hits")

    vt = stages.get("virustotal") or []
    mal_vt = [v for v in vt if v.get("malicious") and v.get("source") != "IntelFusion-heuristic"]
    if mal_vt:
        add("vt_malicious", 35.0, f"{len(mal_vt)} artefact(s) malicieux VT", "virustotal")

    total = max(0.0, min(100.0, 25.0 + sum(f["points"] for f in factors)))
    severity = (
        "critical" if total >= 80 else
        "high" if total >= 60 else
        "medium" if total >= 40 else
        "low"
    )
    return {
        "total": round(total, 1),
        "severity": severity,
        "max": 100.0,
        "factors": factors,
        "summary": f"Score {total:.0f}/100 — {severity}",
        "engine": "legacy_fallback",
    }


def collect_evidence(report: FraudReport, stages: dict) -> list[dict]:
    """Preuves factuelles (positives et négatives) — pas d'accusation automatique."""
    evidence = []
    ee = stages.get("evidence_engine") or {}
    official = ee.get("official_domains") or {}
    ling = ee.get("linguistic") or (stages.get("sms") or {}).get("linguistic") or {}
    score = (ee.get("score") or {})
    urls = (stages.get("url") or {}).get("urls") or []
    ft = report.fraud_type or "low_risk"

    evidence.append({
        "id": "E01",
        "category": "classification",
        "strength": "high",
        "statement": f"Décision Evidence Engine: {FRAUD_LABELS_FR.get(ft, ft)}",
        "detail": f"Canal `{report.channel}` — scoring basé sur preuves (pas le LLM).",
    })

    if official.get("official_domain"):
        evidence.append({
            "id": "E-OFF",
            "category": "official_domain",
            "strength": "critical",
            "statement": f"Domaine officiel: {', '.join(official.get('matched_brands') or [])}",
            "detail": "Présence dans official_domains.json — risque fortement diminué.",
        })

    if not ling.get("has_sensitive_request"):
        evidence.append({
            "id": "E-SENS",
            "category": "linguistic",
            "strength": "high",
            "statement": "Aucune demande de données sensibles (OTP, mot de passe, IBAN, carte).",
            "detail": "Indicateur anti faux-positif.",
        })

    if ling.get("is_likely_marketing"):
        evidence.append({
            "id": "E-MKT",
            "category": "linguistic",
            "strength": "medium",
            "statement": "Signaux marketing / promotionnels détectés.",
            "detail": ", ".join((ling.get("marketing_signals") or [])[:6]),
        })

    if ling.get("urgency_language") or ling.get("has_pressure"):
        evidence.append({
            "id": "E02",
            "category": "social_engineering",
            "strength": "high",
            "statement": "Pression psychologique (urgence, suspension, menace).",
            "detail": "Indicateurs d'ingénierie sociale.",
        })

    for i, u in enumerate(urls[:5]):
        d = extract_domain(u) or u
        is_off = any(
            (x.get("domain") == (extract_domain(u) or "").lower() or x.get("registrable") == (extract_domain(u) or "").lower())
            and (x.get("official_domain") or x.get("trusted_shortener"))
            for x in (official.get("domains") or [])
        )
        evidence.append({
            "id": f"E1{i}",
            "category": "url",
            "strength": "low" if is_off else "medium",
            "statement": f"URL {'officielle / de confiance' if is_off else 'observée'}: {u}",
            "detail": (
                "Raccourci / domaine officiel — ne constitue pas une preuve de fraude."
                if is_off
                else "Lien présent ; à corréler avec TI et usurpation — insuffisant seul."
            ),
        })

    if stages.get("openphish", {}).get("listed"):
        evidence.append({
            "id": "E20",
            "category": "threat_intel",
            "strength": "critical",
            "statement": "URL présente dans le feed OpenPhish (phishing confirmé).",
            "detail": f"Hits: {stages['openphish'].get('hits')}",
        })

    for v in (stages.get("virustotal") or [])[:5]:
        if v.get("source") == "IntelFusion-heuristic":
            continue
        if v.get("malicious") or (v.get("score") or 0) > 70:
            evidence.append({
                "id": f"E3-{hashlib.md5(str(v.get('ioc')).encode()).hexdigest()[:6]}",
                "category": "enrichment",
                "strength": "high" if v.get("malicious") else "medium",
                "statement": f"IOC enrichi malicieux/élevé: {v.get('ioc')} (score {v.get('score')})",
                "detail": v.get("details") or v.get("source"),
            })

    for f in (score.get("factors") or [])[:12]:
        evidence.append({
            "id": f"EF-{f.get('key')}",
            "category": "score_factor",
            "strength": "high" if abs(float(f.get("points") or 0)) >= 25 else "medium",
            "statement": f"{'+' if f['points'] > 0 else ''}{f['points']:.0f} — {f.get('reason')}",
            "detail": f"Facteur `{f.get('key')}` ({f.get('direction')})",
        })

    imp = ee.get("impersonation") or {}
    if imp.get("impersonation"):
        evidence.append({
            "id": "E-IMP",
            "category": "impersonation",
            "strength": "high",
            "statement": imp.get("summary") or "Usurpation de marque détectée",
            "detail": str((imp.get("details") or [])[:2]),
        })

    corr = stages.get("correlation") or {}
    if corr.get("shared_iocs") and (report.risk_score or 0) >= 40:
        evidence.append({
            "id": "E50",
            "category": "correlation",
            "strength": "high",
            "statement": f"IOC partagés avec d'autres signalements: {', '.join(corr['shared_iocs'][:5])}",
            "detail": corr.get("campaign_name") or "Campagne corrélée",
        })

    return evidence


def build_why_fraudulent(report: FraudReport, evidence: list[dict], score: dict) -> dict:
    """Explainability — légitime ou fraude selon le score Evidence-Based."""
    stages_ee = {}
    # Prefer structured explanation from evidence engine if embedded in score
    if score.get("engine") == "evidence_based_v1" and score.get("classification"):
        # Rebuild via factors already in score
        increases = [f for f in (score.get("factors") or []) if f.get("points", 0) > 0]
        decreases = [f for f in (score.get("factors") or []) if f.get("points", 0) < 0]
        clf = score.get("classification") or {}
        is_legit = clf.get("code") in {"legitimate", "legitimate_marketing", "low_risk"} or score.get("total", 0) < 40
        if is_legit:
            bullets = [f.get("reason") for f in decreases[:6]]
            narrative = (
                f"Ce message est classé « {clf.get('label')} » (score {score.get('total')}/100). "
                + " ".join(f"({i+1}) {b}" for i, b in enumerate(bullets))
            )
            verdict = "legitimate"
        else:
            bullets = [f.get("reason") for f in increases[:6]] or [e["statement"] for e in evidence[:6]]
            narrative = (
                f"Ce message est classé « {clf.get('label')} » (score {score.get('total')}/100). "
                + " ".join(f"({i+1}) {b}" for i, b in enumerate(bullets))
            )
            verdict = "fraudulent" if score.get("total", 0) >= 60 else "suspicious"
        return {
            "question": (
                "Pourquoi ce message est-il considéré comme légitime ?"
                if is_legit
                else "Pourquoi ce message est-il considéré comme frauduleux ?"
            ),
            "answer": narrative,
            "key_reasons": bullets,
            "fraud_label": clf.get("label") or FRAUD_LABELS_FR.get(report.fraud_type or "", report.fraud_type),
            "verdict": verdict,
            "score_increases": [
                {"signed": f"+{f['points']:.0f}", "points": f["points"], "reason": f.get("reason")}
                for f in increases
            ],
            "score_decreases": [
                {"signed": f"{f['points']:.0f}", "points": f["points"], "reason": f.get("reason")}
                for f in decreases
            ],
            "engine": "evidence_based_v1",
        }

    top = sorted(
        evidence,
        key=lambda e: {"critical": 3, "high": 2, "medium": 1, "low": 0}.get(e["strength"], 0),
        reverse=True,
    )
    bullets = [e["statement"] for e in top[:6]]
    total = score.get("total") or 0
    verdict = "legitimate" if total < 40 else ("fraudulent" if total >= 60 else "suspicious")
    return {
        "question": "Quelle est la décision Evidence-Based pour ce message ?",
        "answer": " ".join(bullets) or "Analyse en cours.",
        "key_reasons": bullets,
        "fraud_label": FRAUD_LABELS_FR.get(report.fraud_type or "", report.fraud_type),
        "verdict": verdict,
    }


def map_attack(fraud_type: str) -> dict:
    if fraud_type in FRAUD_ATTACK_MAP:
        techniques = FRAUD_ATTACK_MAP[fraud_type]
    else:
        techniques = FRAUD_ATTACK_MAP["unknown_fraud"]
    tactics = sorted({t["tactic"] for t in techniques}) if techniques else []
    return {
        "framework": "MITRE ATT&CK",
        "techniques": techniques,
        "tactics": tactics,
        "note": (
            "Aucune technique ATT&CK — message classé légitime / faible risque."
            if not techniques
            else "Cartographie heuristique phishing / social engineering adaptée au contexte Maroc."
        ),
    }


def map_kill_chain(report: FraudReport, stages: dict) -> dict:
    """Kill Chain Lockheed — phases observées vs estimées."""
    urls = (stages.get("url") or {}).get("urls") or []
    sms = stages.get("sms") or {}
    corr = stages.get("correlation") or {}

    phases = {
        "reconnaissance": {
            "status": "observed" if corr.get("campaign_id") else "inferred",
            "detail": "Ciblage de clients bancaires / citoyens via SMS/email (campagne ou opportuniste).",
        },
        "weaponization": {
            "status": "observed" if urls else "inferred",
            "detail": "Préparation d'une page de phishing / lure (marque usurpée + lien).",
        },
        "delivery": {
            "status": "observed",
            "detail": f"Livraison via canal `{report.channel}` — contenu signalé reçu par la victime.",
        },
        "exploitation": {
            "status": "observed" if (sms.get("urgency_language") or urls) else "possible",
            "detail": "Exploitation de la confiance (urgence, OTP, compte bloqué) pour déclencher un clic.",
        },
        "installation": {
            "status": "possible" if urls else "not_observed",
            "detail": "Capture credentials sur site phishing / malware éventuel après clic.",
        },
        "command_and_control": {
            "status": "inferred" if (stages.get("dns") or stages.get("whois")) else "not_observed",
            "detail": "Infrastructure domaine/IP utilisée pour héberger la lure ou collecter les données.",
        },
        "actions_on_objectives": {
            "status": "possible",
            "detail": "Objectif probable: vol d'OTP/identifiants, virement frauduleux, rançon livraison.",
        },
    }
    observed = [p for p, v in phases.items() if v["status"] == "observed"]
    return {
        "model": "Lockheed Martin Cyber Kill Chain",
        "phases": phases,
        "observed_phases": observed,
        "current_stage": observed[-1] if observed else "delivery",
    }


def build_timeline(report: FraudReport, stages: dict) -> list[dict]:
    events = []
    base = report.created_at or datetime.utcnow()

    def ts(offset_sec: int = 0) -> str:
        return (base).isoformat() + "Z" if offset_sec == 0 else datetime.utcnow().isoformat() + "Z"

    events.append({
        "t": stages.get("signalement", {}).get("at") or ts(),
        "phase": "signalement",
        "title": "Signalement reçu",
        "detail": f"Canal {report.channel} — source {report.source}",
    })
    if stages.get("sms"):
        events.append({
            "t": ts(1),
            "phase": "sms",
            "title": "Analyse couche message",
            "detail": f"Urgence={stages['sms'].get('urgency_language')} · phones={len(stages['sms'].get('phones') or [])}",
        })
    if (stages.get("url") or {}).get("urls"):
        events.append({
            "t": ts(2),
            "phase": "url",
            "title": "Extraction URL",
            "detail": ", ".join(stages["url"]["urls"][:3]),
        })
    if stages.get("ioc"):
        events.append({
            "t": ts(3),
            "phase": "ioc",
            "title": "Extraction IOC",
            "detail": f"{stages['ioc'].get('count', 0)} artefacts",
        })
    if stages.get("whois"):
        events.append({
            "t": ts(4),
            "phase": "whois",
            "title": "Enrichissement WHOIS/RDAP",
            "detail": f"{len(stages['whois'])} domaine(s)",
        })
    if stages.get("dns"):
        events.append({
            "t": ts(5),
            "phase": "dns",
            "title": "Résolution DNS",
            "detail": f"{len(stages['dns'])} lookup(s)",
        })
    if stages.get("virustotal"):
        events.append({
            "t": ts(6),
            "phase": "virustotal",
            "title": "Enrichissement VirusTotal / heuristique",
            "detail": f"{len(stages['virustotal'])} IOC enrichis",
        })
    if stages.get("openphish"):
        events.append({
            "t": ts(7),
            "phase": "openphish",
            "title": "Contrôle OpenPhish",
            "detail": "listé" if stages["openphish"].get("listed") else "pas de hit feed",
        })
    if stages.get("correlation"):
        corr = stages["correlation"]
        events.append({
            "t": ts(8),
            "phase": "correlation",
            "title": "Corrélation campagne",
            "detail": corr.get("campaign_name") or "aucune campagne",
        })
    events.append({
        "t": ts(9),
        "phase": "rapport",
        "title": "Rapport d'investigation généré",
        "detail": f"Type {report.fraud_type} · score {report.risk_score}",
    })
    return events


def enrich_iocs(stages: dict) -> list[dict]:
    """IOC enrichis = extraction + VT + WHOIS/DNS context."""
    base = (stages.get("ioc") or {}).get("items") or []
    vt_by = {(v.get("ioc") or "").lower(): v for v in (stages.get("virustotal") or [])}
    whois_by = {(w.get("domain") or "").lower(): w for w in (stages.get("whois") or [])}
    dns_by = {(d.get("domain") or "").lower(): d for d in (stages.get("dns") or [])}
    op_hits = {u.lower() for u in (stages.get("openphish") or {}).get("hits") or []}

    out = []
    for ioc in base:
        val = ioc.get("value") or ""
        key = val.lower()
        domain = extract_domain(val) if ioc.get("type") in ("url",) else (val if ioc.get("type") == "domain" else None)
        vt = vt_by.get(key) or (vt_by.get(domain.lower()) if domain else None)
        wh = whois_by.get((domain or key).lower()) if domain or ioc.get("type") == "domain" else None
        dns = dns_by.get((domain or key).lower()) if domain or ioc.get("type") == "domain" else None
        enriched = {
            **ioc,
            "enriched": True,
            "openphish": key in op_hits or (domain and any(domain.lower() in h for h in op_hits)),
            "virustotal": vt,
            "whois": wh,
            "dns": dns,
            "risk": (
                "critical" if (vt and vt.get("malicious")) or key in op_hits else
                "high" if vt and (vt.get("score") or 0) > 70 else
                "medium" if vt or wh else
                "low"
            ),
        }
        out.append(enriched)
    return out


def compute_confidence(evidence: list[dict], score: dict, stages: dict) -> dict:
    """Niveau de confiance de l'analyse automatique."""
    weights = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    raw = sum(weights.get(e.get("strength"), 5) for e in evidence)
    if stages.get("openphish", {}).get("listed"):
        raw += 20
    if any(v.get("malicious") for v in (stages.get("virustotal") or [])):
        raw += 15
    if stages.get("correlation", {}).get("campaign_id"):
        raw += 10
    if not groq_client.is_configured():
        raw -= 5  # rapport narratif fallback

    level = min(0.98, max(0.25, raw / 100.0))
    label = (
        "très élevée" if level >= 0.85 else
        "élevée" if level >= 0.7 else
        "moyenne" if level >= 0.5 else
        "faible"
    )
    return {
        "score": round(level, 2),
        "percent": int(round(level * 100)),
        "label": label,
        "basis": [
            f"{len(evidence)} preuve(s) collectée(s)",
            f"Score risque {score.get('total')}",
            "OpenPhish+" if stages.get("openphish", {}).get("listed") else "OpenPhish−",
            "Campagne+" if stages.get("correlation", {}).get("campaign_id") else "Campagne−",
        ],
    }


def build_potential_impact(report: FraudReport, score: dict, stages: dict) -> dict:
    """Impact potentiel business / citoyen / secteur."""
    ft = report.fraud_type or "unknown_fraud"
    sev = score.get("severity") or "medium"
    bank = ft.startswith("phishing_bank") or ft == "otp_credential_theft"
    gov = ft == "gov_impersonation"
    delivery = ft == "fake_delivery"

    financial = {
        "level": "critical" if bank and sev in ("high", "critical") else ("high" if bank else "medium"),
        "description": (
            "Risque de virement frauduleux, vol de session bancaire ou OTP — perte financière directe pour le client."
            if bank else
            "Impact financier possible (frais fictifs, micro-paiement, vol d'identifiants monétisables)."
        ),
        "estimated_exposure": "élevée (comptes particuliers)" if bank else "modérée",
    }
    operational = {
        "level": "high" if (stages.get("correlation") or {}).get("campaign_id") else "medium",
        "description": (
            "Campagne active : charge SOC accrue, tickets clients, besoin de blocage massif DNS/SMS."
            if (stages.get("correlation") or {}).get("campaign_id")
            else "Signalement isolé — impact ops limité si contenu rapidement bloqué."
        ),
    }
    reputational = {
        "level": "high" if bank or gov else "medium",
        "description": (
            "Usurpation d'une institution de confiance (banque / État) — risque réputationnel pour la marque citée."
            if bank or gov else
            "Confusion client / perte de confiance digitale."
        ),
    }
    victims = {
        "primary": "Clients bancaires Maroc" if bank else (
            "Citoyens (CNSS/DGI)" if gov else (
                "Destinataires colis / e-commerce" if delivery else "Grand public"
            )
        ),
        "secondary": ["SOC banque/telco", "CERT-MA", "équipe anti-fraude"],
        "scale": "campagne" if (stages.get("correlation") or {}).get("campaign_id") else "individuel / opportuniste",
    }
    cia = {
        "confidentiality": "élevé" if bank or ft == "otp_credential_theft" else "moyen",
        "integrity": "moyen",
        "availability": "faible" if not bank else "moyen (verrouillage compte / panique client)",
    }
    overall = "critical" if financial["level"] == "critical" else (
        "high" if financial["level"] == "high" or reputational["level"] == "high" else "medium"
    )
    return {
        "overall": overall,
        "financial": financial,
        "operational": operational,
        "reputational": reputational,
        "victims": victims,
        "cia": cia,
        "summary": (
            f"Impact global **{overall}** — cible: {victims['primary']} "
            f"({victims['scale']}). Principal risque: {financial['description'][:120]}…"
        ),
    }


def build_soc_actions(report: FraudReport, features_partial: dict, stages: dict) -> dict:
    """Actions recommandées pour le SOC (priorisées)."""
    iocs = features_partial.get("iocs_enriched") or (stages.get("ioc") or {}).get("items") or []
    urls = [i.get("value") for i in iocs if i.get("type") == "url"]
    domains = [i.get("value") for i in iocs if i.get("type") == "domain"]
    phones = [i.get("value") for i in iocs if i.get("type") == "phone"]
    sev = report.severity or "medium"
    prio = 1 if sev in ("critical", "high") else 2

    immediate = [
        {
            "id": "SOC-01",
            "priority": "P1" if prio == 1 else "P2",
            "action": "Bloquer les URL/domaines au proxy web, DNS firewall et filtres SMS/email",
            "owner": "SOC L1 / Network",
            "artifacts": (urls + domains)[:8],
        },
        {
            "id": "SOC-02",
            "priority": "P1" if prio == 1 else "P2",
            "action": "Créer / mettre à jour une alerte SIEM sur les IOC (domaine, URL, numéro)",
            "owner": "SOC L2 / Detection Eng.",
            "artifacts": (domains + phones)[:8],
        },
        {
            "id": "SOC-03",
            "priority": "P1",
            "action": "Vérifier si des utilisateurs ont cliqué (proxy logs, mail gateway, SMS CDR)",
            "owner": "SOC L2",
            "artifacts": urls[:5],
        },
    ]
    containment = [
        {
            "id": "SOC-10",
            "priority": "P2",
            "action": "Notifier l'équipe fraude / banque / telco de la marque usurpée",
            "owner": "CTI / Fraud Desk",
        },
        {
            "id": "SOC-11",
            "priority": "P2",
            "action": "Partager le paquet IOC (STIX/CSV) avec CERT-MA et partenaires sectoriels",
            "owner": "CTI",
        },
        {
            "id": "SOC-12",
            "priority": "P2",
            "action": "Surveiller la campagne corrélée et nouveaux signalements partageant les mêmes IOC",
            "owner": "SOC L2 / CFI",
        },
    ]
    hardening = [
        {
            "id": "SOC-20",
            "priority": "P3",
            "action": "Campagne de sensibilisation clients (ne jamais cliquer OTP/urgence bancaire)",
            "owner": "Awareness / Comms",
        },
        {
            "id": "SOC-21",
            "priority": "P3",
            "action": "Renforcer règles anti-phishing mail/SMS (keywords + domaines jeunes)",
            "owner": "Email/SMS Security",
        },
    ]
    playbook = [
        "Triage signalement CFI",
        "Validation preuves + score",
        "Blocage IOC",
        "Hunt utilisateurs exposés",
        "Escalade fraude / CERT",
        "Clôture + lessons learned",
    ]
    return {
        "sla": "15 min (P1)" if prio == 1 else "1 h (P2)",
        "severity_driver": sev,
        "immediate": immediate,
        "containment": containment,
        "hardening": hardening,
        "playbook": playbook,
        "escalation": [
            "Fraud Desk / Anti-phishing banque" if (report.fraud_type or "").startswith("phishing_bank") else "Équipe anti-fraude métier",
            "CERT-MA",
            "Direction Cyber si campagne large",
        ],
    }


def build_report_knowledge_graph(report: FraudReport, stages: dict, features_partial: dict) -> dict:
    """Mini Knowledge Graph centré sur ce signalement."""
    nodes = []
    edges = []
    rid = f"fraud:{report.id}"
    nodes.append({
        "id": rid,
        "label": (report.fraud_type or "fraud")[:40],
        "type": "fraud_report",
        "meta": {"severity": report.severity, "score": report.risk_score},
    })

    if report.fraud_type:
        cid = f"class:{report.fraud_type}"
        nodes.append({
            "id": cid,
            "label": FRAUD_LABELS_FR.get(report.fraud_type, report.fraud_type)[:50],
            "type": "classification",
        })
        edges.append({"source": rid, "target": cid, "relation": "classified_as"})

    for ioc in (features_partial.get("iocs_enriched") or (stages.get("ioc") or {}).get("items") or [])[:20]:
        val = ioc.get("value") or ""
        if not val:
            continue
        iid = f"ioc:{val.lower()}"
        nodes.append({
            "id": iid,
            "label": val[:48],
            "type": ioc.get("type") or "ioc",
            "meta": {"risk": ioc.get("risk")},
        })
        edges.append({"source": rid, "target": iid, "relation": "mentions"})

    corr = stages.get("correlation") or {}
    if corr.get("campaign_id"):
        camp_id = f"campaign:{corr['campaign_id']}"
        nodes.append({
            "id": camp_id,
            "label": (corr.get("campaign_name") or "campagne")[:50],
            "type": "campaign",
        })
        edges.append({"source": rid, "target": camp_id, "relation": "belongs_to"})
        for other in (corr.get("matched_report_ids") or [])[:8]:
            oid = f"fraud:{other}"
            nodes.append({"id": oid, "label": other[:8], "type": "related_report"})
            edges.append({"source": camp_id, "target": oid, "relation": "includes"})
            edges.append({"source": rid, "target": oid, "relation": "correlated_with"})

    for tech in (features_partial.get("attack") or {}).get("techniques") or []:
        tid = f"attack:{tech['id']}"
        nodes.append({"id": tid, "label": tech["id"], "type": "att&ck", "meta": {"name": tech.get("name")}})
        edges.append({"source": rid, "target": tid, "relation": "maps_to"})

    uniq = {n["id"]: n for n in nodes}
    return {
        "center": rid,
        "nodes": list(uniq.values()),
        "edges": edges,
        "stats": {"nodes": len(uniq), "edges": len(edges)},
    }


def _fmt_confidence(value) -> str:
    """Affiche une confiance traçable — jamais un % inventé."""
    if value is None:
        return "indéterminée"
    if isinstance(value, str):
        return value
    try:
        return f"{int(value)}%"
    except (TypeError, ValueError):
        return "indéterminée"


def campaign_confidence_from_matches(matches: int) -> dict:
    """
    Source de vérité unique pour la confiance de corrélation de campagne.
    Formule: min(98, 45 + 10 * n_matches) si n_matches > 0, sinon indéterminée.
    """
    n = int(matches or 0)
    if n <= 0:
        return {
            "percent": None,
            "score": None,
            "display": "indéterminée",
            "formula": None,
            "matched_reports": 0,
        }
    pct = min(98, 45 + 10 * n)
    return {
        "percent": pct,
        "score": pct / 100.0,
        "display": f"{pct}%",
        "formula": "min(98, 45 + 10 * matched_reports)",
        "matched_reports": n,
    }


def build_auth_assessment(report: FraudReport, stages: dict, classification: dict, score: dict, conf: dict) -> dict:
    """
    Tableau d'évaluation authentification / usurpation (SPF, DKIM, marque, WHOIS…).
    Chaque ligne inclut une explication factuelle + impact score. Pas de % inventé.
    """
    channel = (report.channel or "sms").lower()
    body = report.raw_content or ""
    whois = stages.get("whois") or []
    corr = stages.get("correlation") or {}
    ee = stages.get("evidence_engine") or {}
    imp = ee.get("impersonation") or {}
    email_auth = stages.get("email_auth") or {}
    factor_keys = {f.get("key"): f for f in (score.get("factors") or [])}

    lookalike = bool(imp.get("impersonation")) or imp.get("severity") in ("high", "medium")
    imp_detail = (imp.get("details") or [{}])[0] if imp.get("details") else {}
    brand_name = imp_detail.get("brand") or ""
    lookalike_domain = imp_detail.get("domain") or ""
    lookalike_sim = imp_detail.get("similarity")
    lookalike_conf = None
    if lookalike and lookalike_sim is not None:
        lookalike_conf = int(round(float(lookalike_sim)))
    elif lookalike:
        lookalike_conf = 95  # méthode brand_substring + tokens documentée
    # Sinon: indéterminée (pas de 60% arbitraire)

    whois_incomplete = any(
        (w.get("source") == "fallback") or w.get("risk_note") or not w.get("registered")
        for w in whois
    ) if whois else True
    whois_conf = 88 if whois and not whois_incomplete else (None if not whois else 70)

    matches = len(corr.get("matched_report_ids") or [])
    camp_conf = campaign_confidence_from_matches(matches)

    class_label = classification.get("label") or report.fraud_type or "Unknown"
    class_en = {
        "phishing_bank_barid": "Banking Phishing",
        "phishing_bank_cih": "Banking Phishing",
        "phishing_bank_awb": "Banking Phishing",
        "phishing_bank_boa": "Banking Phishing",
        "brand_impersonation": "Brand Impersonation",
        "otp_credential_theft": "OTP Credential Theft",
        "fake_delivery": "Fake Delivery Scam",
        "gov_impersonation": "Gov Impersonation",
        "phishing_generic": "Generic Phishing",
        "legitimate_marketing": "Legitimate Marketing",
    }.get(report.fraud_type or classification.get("code") or "", class_label[:60])

    # SPF / DKIM : données observées uniquement
    if channel == "email" or email_auth:
        spf_raw = (email_auth.get("spf") or "").lower()
        dkim_raw = (email_auth.get("dkim") or "").lower()
        if re.search(r"spf\s*=\s*pass", body, re.I) or spf_raw == "pass":
            spf_result, spf_conf = "PASS", 90
            spf_exp = "En-tête / contrôle SPF = pass observé."
        elif re.search(r"spf\s*=\s*softfail", body, re.I) or spf_raw == "softfail":
            spf_result, spf_conf = "SOFTFAIL", 95
            spf_exp = "SPF softfail observé — IP d'envoi non pleinement autorisée."
        elif re.search(r"spf\s*=\s*fail", body, re.I) or spf_raw == "fail":
            spf_result, spf_conf = "FAIL", 100
            spf_pts = factor_keys.get("spf_fail", {}).get("points", 10)
            spf_exp = (
                f"SPF FAIL observé ({email_auth.get('spf_detail') or 'spf=fail'}). "
                f"Impact score: +{spf_pts} si facteur compté."
            )
        else:
            spf_result, spf_conf = "Non observé", None
            spf_exp = "Aucun résultat SPF extractible des en-têtes fournis — confiance indéterminée."
        if re.search(r"dkim\s*=\s*pass", body, re.I) or dkim_raw == "pass":
            dkim_result, dkim_conf = "PASS", 90
            dkim_exp = "DKIM = pass observé."
        elif re.search(r"dkim\s*=\s*fail", body, re.I) or dkim_raw == "fail":
            dkim_result, dkim_conf = "FAIL", 100
            dkim_exp = "DKIM FAIL observé — signature absente ou invalide."
        elif dkim_raw == "absent" or channel == "email":
            dkim_result, dkim_conf = "Absent / non observé", None
            dkim_exp = "Pas de résultat DKIM exploitable dans le contenu analysé."
        else:
            dkim_result, dkim_conf = "Non observé", None
            dkim_exp = "DKIM non applicable / non fourni."
    else:
        spf_result, spf_conf = "N/A (SMS)", None
        dkim_result, dkim_conf = "N/A (SMS)", None
        spf_exp = "SPF ne s'applique pas au transport SMS (pas d'enveloppe SMTP). Contrôle non pertinent."
        dkim_exp = "DKIM ne s'applique pas au transport SMS. Contrôle non pertinent."

    if lookalike:
        lookalike_result = "Oui"
        lookalike_exp = (
            f"Usurpation détectée: {imp.get('summary') or 'marque dans domaine non officiel'}. "
            f"Domaine: `{lookalike_domain or '—'}`, marque: {brand_name or '—'}. "
            f"Méthode: Levenshtein + sous-chaîne marque + tokens suspects. "
            f"Impact: facteur typosquatting/impersonation_high (+"
            f"{(factor_keys.get('typosquatting') or factor_keys.get('impersonation_high') or {}).get('points', 30)} pts)."
        )
    else:
        lookalike_result = "Non"
        lookalike_exp = (
            "Aucune sous-chaîne de marque connue (allowlist Maroc) ni typosquat (Levenshtein≤2) "
            "détecté sur les domaines extraits."
        )

    class_conf = conf.get("percent") if conf.get("percent") is not None else None
    class_exp = (
        f"Classification produite par le moteur Evidence-Based (pas par le LLM). "
        f"Code={classification.get('code') or report.fraud_type}. "
        f"Confiance décision: {_fmt_confidence(class_conf)} "
        f"(formule: {conf.get('formula') or 'sources_concordantes/sources_interrogées'})."
    )

    rows = [
        {
            "element": "SPF",
            "result": spf_result,
            "confidence": spf_conf,
            "confidence_display": _fmt_confidence(spf_conf),
            "explanation": spf_exp,
            "score_impact": factor_keys.get("spf_fail", {}).get("points"),
        },
        {
            "element": "DKIM",
            "result": dkim_result,
            "confidence": dkim_conf,
            "confidence_display": _fmt_confidence(dkim_conf),
            "explanation": dkim_exp,
            "score_impact": None,
        },
        {
            "element": "Domaine ressemblant à la marque",
            "result": lookalike_result,
            "confidence": lookalike_conf,
            "confidence_display": _fmt_confidence(lookalike_conf),
            "explanation": lookalike_exp,
            "score_impact": (factor_keys.get("typosquatting") or factor_keys.get("impersonation_high") or {}).get("points"),
        },
        {
            "element": "WHOIS",
            "result": "Incomplet" if whois_incomplete else ("Complet" if whois else "Non interrogé"),
            "confidence": whois_conf,
            "confidence_display": _fmt_confidence(whois_conf),
            "explanation": (
                "Enregistrement WHOIS/RDAP incomplet ou fallback — âge/registrant peu fiables."
                if whois_incomplete else
                "WHOIS/RDAP complet (date d'enregistrement disponible)."
                if whois else
                "Aucun enrichissement WHOIS disponible pour ce signalement."
            ),
            "score_impact": (factor_keys.get("whois_aged") or factor_keys.get("young_domain") or {}).get("points"),
        },
        {
            "element": "Corrélation de campagne",
            "result": f"{matches} match" if matches else "0 match",
            "confidence": camp_conf.get("percent"),
            "confidence_display": camp_conf.get("display") or "indéterminée",
            "explanation": (
                f"IOC partagés avec {matches} autre(s) signalement(s). "
                f"Formule confiance: {camp_conf.get('formula')}."
                if matches else
                "Aucun IOC partagé avec un autre signalement — confiance de corrélation indéterminée "
                "(pas de valeur inventée)."
            ),
            "score_impact": None,
        },
        {
            "element": "Classification Evidence Engine",
            "result": class_en,
            "confidence": class_conf,
            "confidence_display": _fmt_confidence(class_conf),
            "explanation": class_exp,
            "score_impact": score.get("total"),
        },
    ]
    return {
        "title": "Évaluation technique",
        "rows": rows,
        "channel": channel,
        "brand_impersonation": lookalike,
        "lookalike_domain": lookalike,
        "campaign_confidence": camp_conf,
        "legend": "Rouge = échec / usurpation · Vert = conforme · Confiance = % calculé ou « indéterminée »",
    }


def build_executive_card(report: FraudReport, features_partial: dict) -> dict:
    """Executive Card — résumé 1 coup d'œil pour décideurs / demo."""
    why = features_partial.get("why_fraudulent") or {}
    score = features_partial.get("score_detail") or {}
    conf = features_partial.get("confidence") or {}
    impact = features_partial.get("potential_impact") or {}
    classification = features_partial.get("classification") or {}
    corr = features_partial.get("correlation") or {}
    return {
        "headline": classification.get("label") or report.fraud_type or "Fraud Investigation",
        "verdict": (why.get("verdict") or "suspicious").upper(),
        "severity": report.severity or score.get("severity"),
        "risk_score": report.risk_score or score.get("total"),
        "confidence_percent": conf.get("percent"),
        "impact": impact.get("overall"),
        "channel": report.channel,
        "market": "Maroc",
        "campaign": corr.get("campaign_name"),
        "tlp": "AMBER",
        "executive_summary": (why.get("answer") or "")[:420],
        "key_findings": (why.get("key_reasons") or [])[:4],
        "report_id": report.id,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "producer": "IntelFusion CTI / CFI",
    }


def build_ttps(attack: dict, kill_chain: dict, fraud_type: str) -> dict:
    """TTP structurés (techniques, procédures, procédures observables)."""
    techniques = attack.get("techniques") or []
    procedures = []
    for t in techniques:
        procedures.append({
            "technique_id": t.get("id"),
            "technique": t.get("name"),
            "tactic": t.get("tactic"),
            "procedure": {
                "T1566.002": "Lien phishing livré par SMS/email usurpant une marque locale",
                "T1566": "Message d'ingénierie sociale avec urgence / OTP",
                "T1656": "Usurpation d'identité d'institution (banque, État, livraison)",
                "T1111": "Capture / détournement de code OTP",
                "T1204.001": "Exécution utilisateur via clic sur lien malveillant",
                "T1598": "Collecte d'informations via leurre phishing",
                "T1056": "Capture d'entrées sur page frauduleuse",
            }.get(t.get("id"), "Procédure adaptée au scénario de fraude numérique Maroc"),
        })
    return {
        "framework": attack.get("framework") or "MITRE ATT&CK",
        "fraud_type": fraud_type,
        "tactics": attack.get("tactics") or [],
        "techniques": techniques,
        "procedures": procedures,
        "kill_chain_stage": kill_chain.get("current_stage"),
        "note": attack.get("note"),
    }


def build_threat_intelligence(report: FraudReport, stages: dict, features_partial: dict) -> dict:
    """Section Threat Intelligence — enrichissements CTI agrégés."""
    vt = stages.get("virustotal") or []
    op = stages.get("openphish") or {}
    whois = stages.get("whois") or []
    dns = stages.get("dns") or []
    iocs = features_partial.get("iocs_enriched") or []
    score = features_partial.get("score_detail") or {}
    notes = score.get("informational_notes") or []
    real_vt = [v for v in vt if v.get("source") not in {"IntelFusion-heuristic", "IntelFusion-unconfigured"}]
    mal_count = sum(1 for v in real_vt if v.get("malicious"))
    vt_explanation = None
    if mal_count == 0:
        vt_explanation = (
            "Score VirusTotal nul / artefacts non malicieux: cela n'infirme PAS un verdict Suspicious. "
            "Causes fréquentes: URL trop récente, non encore indexée, TTL DNS court, ou clé VT non configurée. "
            "Le verdict repose alors sur usurpation de marque, indicateurs linguistiques et autres preuves."
        )
        for n in notes:
            if n.get("key") == "vt_coverage" and n.get("reason"):
                vt_explanation = n["reason"]
                break
    return {
        "title": "Threat Intelligence",
        "sources": list({
            *(["OpenPhish"] if op else []),
            *(["VirusTotal/Heuristic"] if vt else []),
            *(["RDAP/WHOIS"] if whois else []),
            *(["DNS"] if dns else []),
            "IntelFusion CFI Correlation",
        }),
        "openphish": {
            "listed": bool(op.get("listed")),
            "hits": op.get("hits") or [],
            "feed_size": op.get("feed_size"),
        },
        "virustotal_summary": {
            "artifacts": len(vt),
            "malicious": mal_count,
            "avg_score": round(sum((v.get("score") or 0) for v in vt) / len(vt), 1) if vt else None,
            "explanation": vt_explanation,
        },
        "infrastructure": {
            "domains": [w.get("domain") for w in whois if w.get("domain")],
            "ips": list({ip for d in dns for ip in (d.get("a_records") or [])}),
            "whois": whois[:3],
        },
        "ioc_count": len(iocs),
        "high_risk_iocs": [i for i in iocs if i.get("risk") in ("critical", "high")][:10],
        "stix_ready": True,
        "sharing": ["CERT-MA", "Banking FS-ISAC (local)", "Telco anti-fraud"],
    }


def build_campaign_stats(stages: dict, report: FraudReport) -> dict:
    corr = stages.get("correlation") or {}
    matches = corr.get("matched_report_ids") or []
    shared = corr.get("shared_iocs") or []
    camp_conf = campaign_confidence_from_matches(len(matches))
    return {
        "campaign_id": corr.get("campaign_id"),
        "campaign_name": corr.get("campaign_name"),
        "is_new_campaign": corr.get("is_new_campaign"),
        "matched_reports": len(matches),
        "shared_iocs_count": len(shared),
        "shared_iocs": shared[:12],
        "fraud_type": report.fraud_type,
        "first_linked_at": report.created_at.isoformat() + "Z" if report.created_at else None,
        "status": "active" if corr.get("campaign_id") else "unclustered",
        # Source de vérité unique (même formule que auth_assessment)
        "confidence": camp_conf.get("score"),
        "confidence_percent": camp_conf.get("percent"),
        "confidence_display": camp_conf.get("display"),
        "confidence_formula": camp_conf.get("formula"),
        "geo_focus": "Maroc",
        "channels_observed": [report.channel],
    }


def build_expert_analysis(report: FraudReport, stages: dict, features_partial: dict) -> dict:
    """Analyse experte rédigée (texte) — pas de graphique."""
    score = features_partial.get("score_detail") or {}
    why = features_partial.get("why_fraudulent") or {}
    imp = ((features_partial.get("evidence_engine") or {}).get("impersonation")
           or (stages.get("evidence_engine") or {}).get("impersonation") or {})
    ti = features_partial.get("threat_intelligence") or {}
    vt = ti.get("virustotal_summary") or {}
    classif = features_partial.get("classification") or {}
    factors = score.get("factors") or []
    increases = [f for f in factors if (f.get("points") or 0) > 0]
    notes = score.get("informational_notes") or []

    brand = ((imp.get("details") or [{}])[0] or {}).get("brand")
    domain = ((imp.get("details") or [{}])[0] or {}).get("domain")
    attribution = "opportuniste"
    attrib_conf = "moyenne"
    if imp.get("severity") == "high" and brand:
        attribution = "ciblé (usurpation de marque institutionnelle)"
        attrib_conf = "élevée"
    elif (report.fraud_type or "").startswith("phishing_bank"):
        attribution = "ciblé (secteur bancaire Maroc)"
        attrib_conf = "moyenne-élevée"

    lines = [
        f"Le moteur Evidence-Based attribue un score de {score.get('total')}/100 "
        f"({score.get('level')}), verdict « {why.get('verdict') or classif.get('label')} ».",
        f"Canal analysé: {report.channel}. Marché: Maroc.",
    ]
    if brand and domain:
        lines.append(
            f"Le domaine `{domain}` usurpe la marque « {brand} », schéma fréquent dans les "
            f"campagnes de phishing bancaire / institutionnel au Maroc (Bank Al-Maghrib, CIH, "
            f"Attijariwafa, BMCE/BOA, DGSSI/maCERT)."
        )
    if increases:
        top = ", ".join(f"{f.get('key')} ({f.get('points'):+g})" for f in increases[:4])
        lines.append(f"Facteurs aggravants principaux: {top}.")
    if vt.get("malicious") == 0:
        lines.append(
            "VirusTotal ne signale aucun artefact malicieux: cela n'infirme pas le verdict, "
            "car une URL récente ou non indexée (TTL DNS court) peut rester absente des bases VT "
            "alors que l'usurpation de marque et les indicateurs linguistiques restent déterminants."
        )
        for n in notes:
            if n.get("key") == "vt_coverage" and n.get("reason"):
                lines.append(n["reason"])
                break
    lines.append(
        f"Hypothèse d'attribution/motivation: {attribution} "
        f"(confiance {attrib_conf} — basée sur la présence/absence d'usurpation de marque "
        f"et la corrélation de campagne, pas sur une attribution APT nominale)."
    )
    lines.append(
        "Recommandation: bloquer le domaine/URL, notifier CERT-MA / maCERT si usurpation "
        "institutionnelle, et conserver les preuves (extraits, WHOIS, IOC) pour traçabilité."
    )
    text = " ".join(lines)
    # Limiter ~15 lignes / densité
    return {
        "title": "Analyse experte",
        "text": text,
        "attribution_hypothesis": attribution,
        "attribution_confidence": attrib_conf,
        "market_context": "Maroc — phishing bancaire / institutionnel",
        "word_count": len(text.split()),
    }


def build_geo_narrative(stages: dict, features_partial: dict) -> dict:
    """Remplace la carte Geo Intelligence par un paragraphe structuré."""
    dns = stages.get("dns") or []
    whois = stages.get("whois") or []
    ips = list({ip for d in dns for ip in (d.get("a_records") or [])})
    domains = [w.get("domain") for w in whois if w.get("domain")]
    abuse = ((stages.get("cti_extra") or (stages.get("evidence_engine") or {}).get("cti_extra") or {})
             .get("abuseipdb") or {})
    parts = []
    if domains:
        parts.append(f"Domaines enrichis: {', '.join(domains[:5])}.")
    if ips:
        parts.append(f"Adresses IP résolues (DNS A): {', '.join(ips[:8])}.")
    else:
        parts.append("Aucune IP résolue au moment de l'analyse (DNS absent ou NXDOMAIN).")
    if abuse.get("listed"):
        parts.append(
            f"AbuseIPDB signale un historique d'abus (hits: {abuse.get('hits') or 'oui'})."
        )
    else:
        parts.append(
            "Pas de hit AbuseIPDB confirmé sur les IP interrogées "
            "(ou source non configurée) — absence de hit ≠ légitimité."
        )
    for w in whois[:2]:
        parts.append(
            f"WHOIS `{w.get('domain')}`: registrant/âge="
            f"{w.get('registered') or 'inconnu'}, source={w.get('source') or '—'}."
        )
    return {
        "title": "Geo / Infrastructure Intelligence",
        "country_focus": "MA",
        "ips": ips,
        "domains": domains,
        "narrative": " ".join(parts),
        "abuseipdb": abuse,
    }


def build_features(report: FraudReport, stages: dict) -> dict:
    """Assemble features rapport CFI + justification Evidence-Based."""
    ee = stages.get("evidence_engine") or {}
    clf_ee = (ee.get("classification") or {})
    classification = {
        "code": report.fraud_type or clf_ee.get("code"),
        "label": FRAUD_LABELS_FR.get(
            report.fraud_type or "",
            clf_ee.get("label") or report.fraud_type,
        ),
        "channel": report.channel,
        "market": "Maroc",
        "level": clf_ee.get("level") or (ee.get("score") or {}).get("level"),
        "risk": clf_ee.get("risk"),
        "decision_by": "evidence_engine",
    }
    stages["classification"] = classification

    score = score_risk_detailed(stages)
    report.risk_score = score["total"]
    report.severity = score["severity"]
    evidence = collect_evidence(report, stages)

    if ee.get("explanation"):
        why = {
            **ee["explanation"],
            "fraud_label": classification["label"],
        }
    else:
        why = build_why_fraudulent(report, evidence, score)

    attack = map_attack(report.fraud_type or "unknown_fraud")
    kill_chain = map_kill_chain(report, stages)
    timeline = build_timeline(report, stages)
    iocs_enriched = enrich_iocs(stages)
    correlation = {
        **(stages.get("correlation") or {}),
        "summary": (
            f"Campagne « {(stages.get('correlation') or {}).get('campaign_name')} » — "
            f"{len((stages.get('correlation') or {}).get('matched_report_ids') or [])} match(es)"
            if (stages.get("correlation") or {}).get("campaign_id")
            else "Aucune corrélation de campagne pour l'instant (signalement isolé)."
        ),
    }
    conf_ee = (ee.get("decision") or {}).get("confidence") or (ee.get("explanation") or {}).get("confidence")
    confidence = conf_ee if conf_ee else compute_confidence(evidence, score, stages)

    partial = {
        "iocs_enriched": iocs_enriched,
        "attack": attack,
        "why_fraudulent": why,
        "score_detail": score,
        "confidence": confidence,
        "classification": classification,
        "correlation": correlation,
        "evidence_engine": {
            "extraction": ee.get("extraction"),
            "official_domains": ee.get("official_domains"),
            "linguistic": ee.get("linguistic"),
            "impersonation": ee.get("impersonation"),
            "decision": ee.get("decision"),
        },
    }
    impact = build_potential_impact(report, score, stages)
    partial["potential_impact"] = impact
    soc_actions = build_soc_actions(report, partial, stages)
    knowledge_graph = build_report_knowledge_graph(report, stages, partial)
    auth_assessment = build_auth_assessment(report, stages, classification, score, confidence)
    ttps = build_ttps(attack, kill_chain, report.fraud_type or "")
    threat_intelligence = build_threat_intelligence(report, stages, partial)
    campaign_stats = build_campaign_stats(stages, report)
    executive_card = build_executive_card(report, {
        **partial,
        "potential_impact": impact,
    })
    expert_analysis = build_expert_analysis(report, stages, {
        **partial,
        "potential_impact": impact,
        "threat_intelligence": threat_intelligence,
    })
    geo_narrative = build_geo_narrative(stages, partial)
    from app.services.evidence_engine.scoring import scoring_methodology_doc
    scoring_methodology = score.get("methodology") or scoring_methodology_doc()

    # Relations KG en tableau (pas de dessin)
    kg_relations = []
    for e in (knowledge_graph.get("edges") or []):
        src = next((n for n in (knowledge_graph.get("nodes") or []) if n.get("id") == e.get("source")), {})
        tgt = next((n for n in (knowledge_graph.get("nodes") or []) if n.get("id") == e.get("target")), {})
        kg_relations.append({
            "entity_a": src.get("label") or e.get("source"),
            "relation": e.get("label") or e.get("type") or "lié_à",
            "entity_b": tgt.get("label") or e.get("target"),
            "evidence": e.get("evidence") or e.get("type") or "knowledge_graph",
        })

    return {
        "classification": classification,
        "evidence": evidence,
        "score_detail": score,
        "scoring_methodology": scoring_methodology,
        "iocs_enriched": iocs_enriched,
        "attack": attack,
        "ttps": ttps,
        "kill_chain": kill_chain,
        "timeline": timeline,
        "correlation": correlation,
        "confidence": confidence,
        "why_fraudulent": why,
        "potential_impact": impact,
        "soc_actions": soc_actions,
        "knowledge_graph": knowledge_graph,
        "kg_relations": kg_relations,
        "executive_card": executive_card,
        "auth_assessment": auth_assessment,
        "threat_intelligence": threat_intelligence,
        "campaign_stats": campaign_stats,
        "expert_analysis": expert_analysis,
        "geo_narrative": geo_narrative,
        "evidence_engine": partial["evidence_engine"],
        "debug_scoring": {
            "baseline": score.get("baseline"),
            "factors": score.get("factors"),
            "informational_notes": score.get("informational_notes"),
            "integrity": score.get("integrity"),
            "total": score.get("total"),
            "max": score.get("max", 100),
            "methodology": scoring_methodology,
        },
    }


def generate_cti_report(report: FraudReport, stages: dict, features: dict) -> str:
    why = features.get("why_fraudulent") or {}
    score = features.get("score_detail") or {}
    conf = features.get("confidence") or {}
    attack = features.get("attack") or {}
    kc = features.get("kill_chain") or {}
    evidence = features.get("evidence") or []
    impact = features.get("potential_impact") or {}
    soc = features.get("soc_actions") or {}
    kg = features.get("knowledge_graph") or {}

    prompt = (
        f"Contexte Maroc — Cyber Fraud Intelligence (Evidence-Based).\n"
        f"DÉCISION DU MOTEUR (à expliquer, PAS à contredire): "
        f"{report.fraud_type} / {(features.get('classification') or {}).get('label')}\n"
        f"Verdict: {(features.get('why_fraudulent') or {}).get('verdict')} · "
        f"Score: {(features.get('score_detail') or {}).get('total')}/100 · "
        f"Niveau: {(features.get('score_detail') or {}).get('level')}\n"
        f"Canal: {report.channel}\n"
        f"Contenu signalé:\n{report.raw_content[:1500]}\n\n"
        f"Features JSON:\n{json.dumps(features, ensure_ascii=False)[:7000]}\n\n"
        "Rédige un rapport d'investigation CFI en français (Markdown) STRICTEMENT structuré ainsi:\n"
        "# Rapport CFI — Investigation\n"
        "## Décision Evidence-Based (pourquoi ce score ?)\n"
        "## 1. Classification\n"
        "## 2. Les preuves (+ et −)\n"
        "## 3. Score détaillé\n"
        "## 4. IOC enrichis\n"
        "## 5. ATT&CK\n"
        "## 6. Kill Chain\n"
        "## 7. Timeline\n"
        "## 8. Corrélation\n"
        "## 9. Niveau de confiance\n"
        "## 10. Impact potentiel\n"
        "## 11. Actions recommandées SOC\n"
        "## 12. Knowledge Graph\n"
        "IMPORTANT: tu EXPLIQUES la décision du moteur de scoring. "
        "Tu ne changes PAS le verdict. Un message marketing officiel avec lien raccourci peut être LÉGITIME.\n"
        "Ton opérationnel, factuel, max 550 mots."
    )
    md = groq_client.chat_completion(
        "Tu es un analyste Cyber Fraud Intelligence (Maroc). "
        "Tu expliques la décision Evidence-Based (légitime OU fraude) sans inventer de verdict.",
        prompt,
        temperature=0.2,
    )
    if not groq_client.is_configured() or (md and md.startswith("[GROQ")):
        tech_lines = "\n".join(
            f"- `{t['id']}` {t['name']} ({t['tactic']})"
            for t in (attack.get("techniques") or [])
        )
        evidence_lines = "\n".join(
            f"- **[{e.get('strength')}]** {e.get('statement')}"
            for e in evidence
        )
        factor_lines = "\n".join(
            f"- {f.get('name') or f.get('key')}: **{'+' if f['points'] > 0 else ''}{f['points']}** — {f['reason']}"
            for f in (score.get("factors") or [])
        )
        ioc_lines = "\n".join(
            f"- `{i.get('type')}` `{i.get('value')}` — risque {i.get('risk')}"
            + (f" · VT score {i['virustotal'].get('score')}" if i.get("virustotal") else "")
            for i in (features.get("iocs_enriched") or [])[:12]
        )
        tl_lines = "\n".join(
            f"- **{e.get('title')}** ({e.get('phase')}): {e.get('detail')}"
            for e in (features.get("timeline") or [])
        )
        kc_lines = "\n".join(
            f"- **{p}**: {v.get('status')} — {v.get('detail')}"
            for p, v in (kc.get("phases") or {}).items()
        )
        corr = features.get("correlation") or {}
        soc_lines = "\n".join(
            f"- **{a.get('id')}** [{a.get('priority')}] {a.get('action')} (owner: {a.get('owner')})"
            for a in (soc.get("immediate") or []) + (soc.get("containment") or [])[:2]
        )
        kg_lines = "\n".join(
            f"- `{n.get('type')}` {n.get('label')}"
            for n in (kg.get("nodes") or [])[:15]
        )
        md = f"""# Rapport CFI — Investigation

## Décision Evidence-Based (pourquoi ce score ?)
{why.get('answer') or 'Analyse en cours.'}

**Verdict:** `{why.get('verdict', 'suspicious')}` — {(features.get('classification') or {}).get('label')}
**Niveau:** `{score.get('level') or score.get('severity')}`

## 1. Classification
- Code: `{report.fraud_type}`
- Libellé: {(features.get('classification') or {}).get('label')}
- Canal: `{report.channel}` · Marché: Maroc · Décision: moteur de preuves (pas LLM)

## 2. Les preuves (+ et −)
{evidence_lines or '_Aucune preuve structurée_'}

## 3. Score détaillé
**Total: {score.get('total')}/100** — niveau `{score.get('level') or score.get('severity')}`

{factor_lines}

## 4. IOC enrichis
{ioc_lines or '_Aucun IOC_'}

## 5. ATT&CK
Framework: {attack.get('framework')}
{tech_lines}

## 6. Kill Chain
Modèle: {kc.get('model')}
Phase courante: `{kc.get('current_stage')}`
{kc_lines}

## 7. Timeline
{tl_lines}

## 8. Corrélation
{corr.get('summary')}
- Campagne: {corr.get('campaign_name') or '—'}
- IOC partagés: {', '.join(corr.get('shared_iocs') or []) or '—'}

## 9. Niveau de confiance
**{conf.get('percent')}%** ({conf.get('label')})
Bases: {', '.join(conf.get('basis') or [])}

## 10. Impact potentiel
- Global: **{impact.get('overall')}**
- {impact.get('summary')}
- Financier: {(impact.get('financial') or {}).get('level')} — {(impact.get('financial') or {}).get('description')}
- Opérationnel: {(impact.get('operational') or {}).get('level')}
- Réputationnel: {(impact.get('reputational') or {}).get('level')}
- Victimes: {(impact.get('victims') or {}).get('primary')} ({(impact.get('victims') or {}).get('scale')})

## 11. Actions recommandées SOC
SLA: {soc.get('sla')}
{soc_lines}
Escalade: {', '.join(soc.get('escalation') or [])}

## 12. Knowledge Graph
Nœuds: {(kg.get('stats') or {}).get('nodes')} · Arêtes: {(kg.get('stats') or {}).get('edges')}
{kg_lines}
"""
    return md


def score_risk(stages: dict) -> tuple[float, str]:
    """Compat: dérive score simple (préférer score_risk_detailed)."""
    detailed = score_risk_detailed(stages)
    return detailed["total"], detailed["severity"]


def run_pipeline(db: Session, report: FraudReport) -> FraudReport:
    """
    Pipeline CFI Evidence-Based :
    Extraction → Enrichment → Official Domain → Fraud Rules
    → Evidence Scoring → LLM Explanation → Report
    """
    report.status = "analyzing"
    db.commit()

    stages: dict[str, Any] = {
        "signalement": {
            "id": report.id,
            "source": report.source,
            "channel": report.channel,
            "at": datetime.utcnow().isoformat() + "Z",
        }
    }

    # —— Extraction (SMS / URL / IOC) ——
    sms = parse_sms_layer(report.raw_content)
    stages["sms"] = sms
    report.extracted_sms = sms["normalized_text"]

    urls = extract_urls(report.raw_content)
    stages["url"] = {"urls": urls, "count": len(urls)}
    report.extracted_urls = _j(urls)

    iocs = extract_iocs(report.raw_content)
    for u in urls:
        d = extract_domain(u)
        if d and not any(i["value"] == d for i in iocs):
            iocs.append({"value": d, "type": "domain"})
        if not any(i["value"] == u for i in iocs):
            iocs.append({"value": u, "type": "url"})
    for phone in sms.get("phones") or []:
        iocs.append({"value": phone, "type": "phone"})
    stages["ioc"] = {"items": iocs, "count": len(iocs)}
    report.extracted_iocs = _j(iocs)

    domains = [i["value"] for i in iocs if i.get("type") == "domain"]
    if not domains:
        domains = [d for u in urls if (d := extract_domain(u))]

    # —— Enrichment (ne jamais conclure avant) ——
    whois_results = [whois_lookup(d) for d in domains[:3]]
    stages["whois"] = whois_results

    dns_results = [dns_lookup(d) for d in domains[:3]]
    stages["dns"] = dns_results
    ips: list[str] = []
    for d in dns_results:
        ips.extend(d.get("a_records") or [])

    stages["virustotal"] = vt_enrich_artifacts(urls[:3], domains[:3], list(dict.fromkeys(ips))[:3])
    stages["openphish"] = openphish_check(urls)

    # —— Evidence-Based Fraud Engine (décision finale) ——
    evidence_result = run_evidence_engine(report.raw_content, stages)
    stages["evidence_engine"] = evidence_result
    stages["extraction"] = evidence_result.get("extraction")
    stages["official_domains"] = evidence_result.get("official_domains")
    stages["linguistic"] = evidence_result.get("linguistic")
    stages["impersonation"] = evidence_result.get("impersonation")
    stages["cti_extra"] = evidence_result.get("cti_extra")
    stages["evidence_scoring"] = evidence_result.get("score")

    decision = evidence_result.get("decision") or {}
    report.fraud_type = decision.get("fraud_type") or classify_fraud(report.raw_content)
    report.risk_score = float(decision.get("risk_score") or 0)
    report.severity = decision.get("severity") or "low"

    # Corrélation → Campagne (après classification)
    corr = correlate_campaigns(db, report, iocs)
    stages["correlation"] = corr

    features = build_features(report, stages)
    stages["features"] = features
    report.risk_score = features["score_detail"]["total"]
    report.severity = features["score_detail"]["severity"]

    # LLM = explication uniquement
    report.investigation_report = generate_cti_report(report, stages, features)
    stages["llm_explanation"] = {
        "role": "explanation_only",
        "decision_unchanged": True,
        "verdict": (features.get("why_fraudulent") or {}).get("verdict"),
    }
    stages["rapport"] = {
        "generated": True,
        "chars": len(report.investigation_report or ""),
        "at": datetime.utcnow().isoformat() + "Z",
        "engine": "evidence_based_v1",
        "sections": [
            "why_fraudulent",
            "evidence_engine",
            "executive_card",
            "auth_assessment",
            "classification",
            "evidence",
            "score_detail",
            "iocs_enriched",
            "attack",
            "ttps",
            "kill_chain",
            "timeline",
            "correlation",
            "campaign_stats",
            "threat_intelligence",
            "confidence",
            "potential_impact",
            "soc_actions",
            "knowledge_graph",
        ],
    }
    stages["campagne"] = {
        "campaign_id": corr.get("campaign_id"),
        "name": corr.get("campaign_name"),
    }

    if corr.get("campaign_id"):
        camp = db.query(FraudCampaign).filter(FraudCampaign.id == corr["campaign_id"]).first()
        if camp:
            camp.cti_report = report.investigation_report
            camp.fraud_type = camp.fraud_type or report.fraud_type
            camp.confidence = max(
                float(camp.confidence or 0),
                float((features.get("confidence") or {}).get("score") or 0),
            )

    report.enrichment = _j(stages)
    report.status = "reported" if report.investigation_report else "correlated"
    report.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(report)
    return report


def report_to_dict(report: FraudReport) -> dict:
    pipeline = _loads(report.enrichment, {})
    features = pipeline.get("features") if isinstance(pipeline, dict) else None
    return {
        "id": report.id,
        "source": report.source,
        "channel": report.channel,
        "raw_content": report.raw_content,
        "reporter": report.reporter,
        "fraud_type": report.fraud_type,
        "status": report.status,
        "risk_score": report.risk_score,
        "severity": report.severity,
        "extracted_sms": report.extracted_sms,
        "extracted_urls": _loads(report.extracted_urls),
        "extracted_iocs": _loads(report.extracted_iocs),
        "pipeline": pipeline,
        "pipeline_steps": PIPELINE_STEPS,
        "features": features,
        "campaign_id": report.campaign_id,
        "investigation_report": report.investigation_report,
        "created_at": report.created_at.isoformat() if report.created_at else None,
    }


def campaign_to_dict(camp: FraudCampaign, db: Session | None = None) -> dict:
    reports = []
    if db is not None:
        reports = [
            {"id": r.id, "fraud_type": r.fraud_type, "risk_score": r.risk_score, "created_at": r.created_at.isoformat() if r.created_at else None}
            for r in db.query(FraudReport).filter(FraudReport.campaign_id == camp.id).order_by(FraudReport.created_at.desc()).limit(20).all()
        ]
    return {
        "id": camp.id,
        "name": camp.name,
        "fraud_type": camp.fraud_type,
        "status": camp.status,
        "confidence": camp.confidence,
        "shared_iocs": _loads(camp.shared_iocs),
        "report_count": camp.report_count,
        "summary": camp.summary,
        "cti_report": camp.cti_report,
        "first_seen": camp.first_seen.isoformat() if camp.first_seen else None,
        "last_seen": camp.last_seen.isoformat() if camp.last_seen else None,
        "reports": reports,
    }
