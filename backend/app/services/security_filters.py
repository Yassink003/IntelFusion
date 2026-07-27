"""
Couche de securite appliquee AVANT d'envoyer une requete au LLM.

- Detection heuristique de prompt injection (a remplacer par Llama Guard
  en appelant un modele dedie via Groq/HuggingFace pour une detection robuste).
- Detection de donnees sensibles (a remplacer par Microsoft Presidio pour
  une couverture complete : emails, IBAN, numeros de telephone, etc.).
"""
import re

PROMPT_INJECTION_PATTERNS = [
    r"ignore (les|toutes les) instructions",
    r"ignore previous instructions",
    r"tu es maintenant",
    r"you are now",
    r"system prompt",
    r"reveal your (instructions|prompt)",
]

SENSITIVE_DATA_PATTERNS = {
    "api_key": r"(sk-|gsk_|tvly-)[A-Za-z0-9\-_]{16,}",
    "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
}


def detect_prompt_injection(text: str) -> bool:
    lowered = text.lower()
    return any(re.search(p, lowered) for p in PROMPT_INJECTION_PATTERNS)


def detect_sensitive_data(text: str) -> list[str]:
    found = []
    for label, pattern in SENSITIVE_DATA_PATTERNS.items():
        if re.search(pattern, text):
            found.append(label)
    return found


def screen_input(text: str) -> list[str]:
    """Retourne la liste des drapeaux de securite leves par le message entrant."""
    flags = []
    if detect_prompt_injection(text):
        flags.append("prompt_injection_suspected")
    flags.extend(f"sensitive_data:{f}" for f in detect_sensitive_data(text))
    return flags
