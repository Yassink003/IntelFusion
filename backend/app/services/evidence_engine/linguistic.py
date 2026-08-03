"""Étape 4 — Analyse linguistique (indicateurs sociaux / fraude)."""
from __future__ import annotations

import re
from typing import Any

# Indicateurs précis — pas de "cliquez" seul (marketing légitime)
INDICATORS: dict[str, list[str]] = {
    "urgence": [r"\burgent\b", r"imm[ée]diat", r"dans\s+\d+\s*(?:h|heures|min)", r"derni[èe]re?\s+chance", r"expire\s+aujourd"],
    "menace": [r"poursuiv", r"plainte", r"police", r"tribunal", r"sanction", r"amende\s+de"],
    "suspension": [r"suspendu", r"bloqu[ée]", r"compte\s+ferm", r"d[ée]sactiv"],
    "expiration": [r"expir", r"p[ée]rim[ée]", r"avant\s+minuit"],
    "otp": [
        r"\botp\b", r"\b2fa\b", r"code\s*(?:secret|sms|de\s*validation|de\s*s[ée]curit[ée])",
        r"saisir\s+(?:le\s+)?code", r"entrez?\s+(?:votre\s+)?code",
    ],
    "mot_de_passe": [r"mot\s*de\s*passe", r"\bpassword\b", r"\bmdp\b", r"identifiants?"],
    "paiement": [r"paiement", r"payez", r"r[ée]gler", r"facture\s+[àa]\s+payer"],
    "virement": [r"virement", r"transfer", r"envoyez?\s+(?:de\s+l[' ])?argent"],
    "cin": [r"\bcin\b", r"carte\s+nationale", r"pi[èe]ce\s+d[' ]identit"],
    "iban": [
        r"(?:envoyez|transmettre|fournir|saisir|indiquer|communiquer).{0,40}(?:\biban\b|\brib\b)",
        r"\biban\b.{0,30}(?:ci[-\s]?dessous|suivant)",
        r"coordonn[ée]es\s+bancaires",
    ],
    "carte_bancaire": [r"carte\s+bancaire", r"num[ée]ro\s+de\s+carte", r"cvv", r"cryptogramme"],
    "code_sms": [r"code\s+(?:re[çc]u\s+par\s+)?sms", r"sms\s+de\s+validation"],
    "connexion": [r"connectez[-\s]?vous", r"se\s+connecter", r"login", r"sign\s*in", r"ouvrir\s+une\s+session"],
    "gagner": [r"vous\s+avez\s+gagn[ée]", r"f[ée]licitations.{0,20}gagn", r"lotterie", r"tombola"],
    "cadeau": [r"cadeau\s+gratuit", r"offre\s+gratuite\s+exceptionnelle", r"r[ée]compense"],
    "argent": [r"gagnez\s+\d+", r"recevez\s+\d+\s*(?:mad|dh|€)"],
    "investissement": [r"investissement", r"rendement\s+garanti", r"trading\s+signal"],
    "crypto": [r"bitcoin", r"\bbtc\b", r"usdt", r"wallet\s+crypto", r"binance"],
}

# Signaux marketing bénins (ne montent PAS le score)
MARKETING_HINTS = [
    r"forfait", r"promo", r"promotion", r"offre", r"yoxo", r"recharge",
    r"appels", r"internet", r"illimit", r"avantage", r"nouveau\s+forf",
    r"3nd", r"kan\s+3tiw", r"9ima",  # darija marketing Orange
]


def analyze_language(text: str) -> dict[str, Any]:
    low = text or ""
    hits: dict[str, list[str]] = {}
    for name, patterns in INDICATORS.items():
        matched = []
        for p in patterns:
            m = re.search(p, low, re.I)
            if m:
                matched.append(m.group(0))
        if matched:
            hits[name] = matched

    marketing = [m.group(0) for p in MARKETING_HINTS if (m := re.search(p, low, re.I))]
    sensitive = any(
        k in hits
        for k in (
            "otp", "mot_de_passe", "iban", "carte_bancaire", "cin",
            "code_sms", "virement", "connexion",
        )
    )
    pressure = any(k in hits for k in ("urgence", "menace", "suspension", "expiration"))

    return {
        "indicators": hits,
        "indicator_count": len(hits),
        "has_sensitive_request": sensitive,
        "has_pressure": pressure,
        "marketing_signals": list(dict.fromkeys(marketing)),
        "is_likely_marketing": bool(marketing) and not sensitive and not pressure,
        # Compat ancien champ — uniquement si vrai OTP / pression, PAS "cliquez"
        "urgency_language": pressure or ("otp" in hits) or ("code_sms" in hits),
    }
