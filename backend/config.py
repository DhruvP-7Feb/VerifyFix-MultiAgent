import os
from dotenv import load_dotenv

# Load .env if present
load_dotenv()


def _parse_cors_origins(raw: str) -> list[str]:
    origins = [o.strip() for o in raw.split(",") if o.strip()]
    # Never allow bare wildcard "*" when credentials are enabled
    filtered = [o for o in origins if o != "*"]
    return filtered or ["http://localhost:3000", "http://127.0.0.1:3000"]


class Config:
    PORT = int(os.getenv("PORT", "5000"))
    DEBUG = os.getenv("FLASK_DEBUG", "True").lower() in ("true", "1", "yes")
    SECRET_KEY = os.getenv("FLASK_SECRET_KEY", "verifyfix-insecure-dev-secret-key-change-in-production")

    # Google Gemini (Primary & Only LLM Provider)
    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")

    # GitHub
    GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")

    # CORS (explicit origins required when supports_credentials=True)
    CORS_ORIGINS = _parse_cors_origins(
        os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    )

    # PostgreSQL
    DATABASE_URL = os.getenv(
        "DATABASE_URL",
        "postgresql+psycopg://verifyfix:verifyfix@localhost:5432/verifyfix",
    )
    ALLOW_DB_FALLBACK = os.getenv("ALLOW_DB_FALLBACK", "true").lower() in ("true", "1", "yes")

    # Local JWT Authentication & Token Encryption (Phase B)
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "") or SECRET_KEY
    JWT_ACCESS_EXPIRES_MINUTES = int(os.getenv("JWT_ACCESS_EXPIRES_MINUTES", "30"))
    JWT_REFRESH_EXPIRES_DAYS = int(os.getenv("JWT_REFRESH_EXPIRES_DAYS", "7"))
    TOKEN_ENCRYPTION_KEY = os.getenv("TOKEN_ENCRYPTION_KEY", "")
    ALLOW_DEMO_AUTH = os.getenv("ALLOW_DEMO_AUTH", "true").lower() in ("true", "1", "yes")
    COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() in ("true", "1", "yes")
    COOKIE_SAMESITE = os.getenv("COOKIE_SAMESITE", "Lax")

    # Sandbox execution (set to false in production to require Docker isolation)
    ALLOW_UNSAFE_HOST_SANDBOX = os.getenv("ALLOW_UNSAFE_HOST_SANDBOX", "true").lower() in ("true", "1", "yes")


config = Config()
GITHUB_TOKEN = config.GITHUB_TOKEN
