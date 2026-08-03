"""
Configuration centrale de l'application, chargee depuis les variables
d'environnement (voir .env.example a la racine du projet).
"""
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"
BACKEND_ENV = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(ROOT_ENV), str(BACKEND_ENV)),
        extra="ignore",
    )

    APP_NAME: str = "IntelFusion CTI Platform"
    ENV: str = "development"

    # SQLite par defaut pour demarrer sans Docker ; override via .env
    DATABASE_URL: str = "sqlite:///./data/intelfusion.db"

    QDRANT_URL: str = "http://localhost:6333"
    QDRANT_COLLECTION: str = "security_docs"

    GROQ_API_KEY: str = ""
    GROQ_MODEL: str = "llama-3.3-70b-versatile"
    # Modele pour raisonnement OSINT (peut etre le meme ou un modele "thinking")
    GROQ_THINKING_MODEL: str = "llama-3.3-70b-versatile"

    JWT_SECRET_KEY: str = "change-me-in-production"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 60 * 24

    VIRUSTOTAL_API_KEY: str = ""
    OTX_API_KEY: str = ""
    MISP_URL: str = ""
    MISP_API_KEY: str = ""
    PHISHTANK_API_KEY: str = ""
    GOOGLE_SAFE_BROWSING_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    SHODAN_API_KEY: str = ""
    ENABLE_URLHAUS: str = "0"
    MOROCCO_COLLECT_INTERVAL_MIN: int = 45

    SERPER_API_KEY: str = ""
    TAVILY_API_KEY: str = ""

    FRONTEND_ORIGIN: str = "http://localhost:5173"


settings = Settings()
