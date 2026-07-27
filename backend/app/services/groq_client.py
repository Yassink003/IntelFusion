"""
Client fin autour de l'API Groq pour l'inference LLM.
Necessite GROQ_API_KEY dans .env.
"""
from groq import Groq

from app.core.config import settings

_client = Groq(api_key=settings.GROQ_API_KEY) if settings.GROQ_API_KEY else None


def is_configured() -> bool:
    return _client is not None


def chat_completion(system_prompt: str, user_message: str) -> str:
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
        temperature=0.2,
    )
    return completion.choices[0].message.content
