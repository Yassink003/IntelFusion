"""
Client fin autour de l'API Groq pour l'inference LLM.
Necessite GROQ_API_KEY dans .env.
"""
from groq import Groq

from app.core.config import settings

_client = Groq(api_key=settings.GROQ_API_KEY) if settings.GROQ_API_KEY else None


def is_configured() -> bool:
    return _client is not None


def chat_completion(system_prompt: str, user_message: str, temperature: float = 0.2) -> str:
    if _client is None:
        return (
            "[GROQ_API_KEY manquante] Reponse simulee : configure ta cle dans .env "
            "pour activer les reponses reelles du LLM."
        )
    completion = _client.chat.completions.create(
        model=settings.GROQ_MODEL,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message},
        ],
        temperature=temperature,
    )
    return completion.choices[0].message.content or ""


def think_completion(system_prompt: str, user_message: str, temperature: float = 0.3) -> str:
    """
    Appel orienté raisonnement (planning / analyse OSINT).
    Utilise GROQ_THINKING_MODEL si défini, sinon GROQ_MODEL.
    """
    if _client is None:
        return (
            '{"thinking":"GROQ_API_KEY manquante","search_queries":[],'
            '"executive_brief":"Configure GROQ_API_KEY","confidence":0}'
        )
    model = settings.GROQ_THINKING_MODEL or settings.GROQ_MODEL
    completion = _client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": system_prompt},
            {
                "role": "user",
                "content": (
                    "Raisonne d'abord, puis fournis la réponse demandée.\n\n"
                    + user_message
                ),
            },
        ],
        temperature=temperature,
        max_tokens=2500,
    )
    return completion.choices[0].message.content or ""
