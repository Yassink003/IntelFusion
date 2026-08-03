"""Étape 1 — Extraction structurée d'artefacts fraude."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

URL_RE = re.compile(
    r"https?://[^\s\"'<>]+|(?:www\.)[a-z0-9.-]+\.[a-z]{2,}(?:/[^\s]*)?",
    re.I,
)
EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b", re.I)
PHONE_RE = re.compile(r"(?:\+212|0)[\s.-]?(?:5|6|7)(?:[\s.-]?\d){8}")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b")
# Demande explicite d'IBAN/RIB (pas le mot isolé ambigu)
IBAN_REQUEST_RE = re.compile(
    r"(?:envoyez|transmettre|fournir|saisir|indiquer|communiquer).{0,40}"
    r"(?:\biban\b|\brib\b|coordonn[ée]es\s+bancaires)|"
    r"(?:\biban\b|\brib\b).{0,30}(?:ci[-\s]?dessous|suivant|ci[-\s]?joint)",
    re.I,
)
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
AMOUNT_RE = re.compile(
    r"(?:(?:mad|dh|€|\$|eur|usd)\s*\d[\d\s.,]*|\d[\d\s.,]*\s*(?:mad|dh|€|\$|eur|usd|dirhams?))",
    re.I,
)
OTP_EXPLICIT_RE = re.compile(
    r"\b(?:otp|2fa|code\s*(?:secret|sms|de\s*validation|de\s*s[ée]curit[ée])|"
    r"saisir\s+(?:le\s+)?code|entrez?\s+(?:le\s+)?code|"
    r"one[-\s]?time|validation\s+code)\b",
    re.I,
)

BRAND_PATTERNS: list[tuple[str, str, str]] = [
    ("orange", "Orange", "telecom"),
    ("yoxo", "Orange Yoxo", "telecom"),
    ("iam|maroc.?telecom", "Maroc Telecom", "telecom"),
    ("inwi", "Inwi", "telecom"),
    ("attijari|wafa.?bank|\\bawb\\b", "Attijariwafa", "bank"),
    ("\\bcih\\b", "CIH Bank", "bank"),
    ("bmce|bank.?of.?africa|\\bboa\\b", "Bank Of Africa", "bank"),
    ("barid", "Al Barid Bank", "bank"),
    ("bank.?al[-\\s]?maghrib|bankalmaghrib|\\bbam\\b", "Bank Al-Maghrib", "bank"),
    ("macert|dgssi", "maCERT / DGSSI", "gov"),
    ("cnss", "CNSS", "gov"),
    ("dgi|imp[oô]ts?", "DGI", "gov"),
    ("amana|chronopost|aramex", "Delivery", "delivery"),
    ("whatsapp|wa\\.me", "WhatsApp", "social"),
    ("facebook|instagram|meta", "Meta", "social"),
    ("bitcoin|btc|usdt|crypto|binance|wallet", "Crypto", "crypto"),
]


def _normalize_url(raw: str) -> str:
    u = raw.strip().rstrip(").,;»\"'")
    if not u.startswith("http"):
        u = "http://" + u
    return u


def extract_domain(url: str) -> str | None:
    try:
        host = urlparse(url).hostname
        return host.lower().lstrip("www.") if host else None
    except Exception:
        return None


def _iban_mod97_ok(iban: str) -> bool:
    """Validation IBAN ISO 13616 (mod 97) — filtre les faux positifs."""
    raw = re.sub(r"\s+", "", (iban or "")).upper()
    if len(raw) < 15 or len(raw) > 34:
        return False
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]+$", raw):
        return False
    rearranged = raw[4:] + raw[:4]
    numeric = ""
    for ch in rearranged:
        if ch.isdigit():
            numeric += ch
        else:
            numeric += str(ord(ch) - 55)
    try:
        return int(numeric) % 97 == 1
    except ValueError:
        return False


def extract_artifacts(text: str) -> dict[str, Any]:
    """Extrait tous les artefacts structurés du message."""
    urls = list(dict.fromkeys(_normalize_url(m) for m in URL_RE.findall(text or "")))
    domains = list(dict.fromkeys(d for u in urls if (d := extract_domain(u))))
    emails = list(dict.fromkeys(EMAIL_RE.findall(text or "")))
    phones = list(dict.fromkeys(PHONE_RE.findall(text or "")))
    ips = list(dict.fromkeys(IP_RE.findall(text or "")))
    # IBAN : uniquement candidats validés mod-97 (évite faux positifs)
    ibans = []
    iban_excerpts = []
    for m in IBAN_RE.finditer(text or ""):
        cand = m.group(1)
        if _iban_mod97_ok(cand):
            ibans.append(cand)
            start = max(0, m.start() - 20)
            end = min(len(text or ""), m.end() + 20)
            iban_excerpts.append((text or "")[start:end].strip())
    ibans = list(dict.fromkeys(ibans))
    iban_request = bool(IBAN_REQUEST_RE.search(text or ""))
    iban_request_excerpt = ""
    if iban_request:
        m = IBAN_REQUEST_RE.search(text or "")
        if m:
            iban_request_excerpt = m.group(0)[:120]

    cards = []
    for m in CARD_RE.findall(text or ""):
        digits = re.sub(r"\D", "", m)
        if 13 <= len(digits) <= 19 and not digits.startswith("212"):
            cards.append(digits)
    cards = list(dict.fromkeys(cards))
    amounts = list(dict.fromkeys(a.strip() for a in AMOUNT_RE.findall(text or "")))

    brands: list[dict] = []
    banks: list[str] = []
    operators: list[str] = []
    socials: list[str] = []
    crypto: list[str] = []
    low = (text or "").lower()
    for pattern, name, category in BRAND_PATTERNS:
        if re.search(pattern, low, re.I):
            brands.append({"name": name, "category": category, "pattern": pattern})
            if category == "bank":
                banks.append(name)
            elif category == "telecom":
                operators.append(name)
            elif category == "social":
                socials.append(name)
            elif category == "crypto":
                crypto.append(name)

    otp_present = bool(OTP_EXPLICIT_RE.search(text or ""))
    otp_excerpt = ""
    if otp_present:
        om = OTP_EXPLICIT_RE.search(text or "")
        if om:
            otp_excerpt = om.group(0)[:80]

    return {
        "urls": urls,
        "domains": domains,
        "emails": emails,
        "phones": phones,
        "ips": ips,
        "brands": brands,
        "banks": banks,
        "operators": operators,
        "socials": socials,
        "crypto": crypto,
        "amounts": amounts,
        "otp": otp_present,
        "otp_excerpt": otp_excerpt,
        "ibans": ibans,
        "iban_excerpts": iban_excerpts,
        "iban_request": iban_request,
        "iban_request_excerpt": iban_request_excerpt,
        "cards": cards,
        "has_short_link": any(
            len((d or "").split(".")) == 2 and len(d.split(".")[0]) <= 6 for d in domains
        ),
        "raw_text": text or "",
    }
