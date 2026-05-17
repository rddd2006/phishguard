"""Application configuration via environment variables."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    APP_NAME: str = "PhishGuard"
    APP_ENV: str = "development"
    API_V1_PREFIX: str = "/api/v1"
    BACKEND_HOST: str = "0.0.0.0"
    BACKEND_PORT: int = 8000

    DATABASE_URL: str = "sqlite:///./backend/phishguard.db"

    CORS_ORIGINS: str = "http://localhost:5173,chrome-extension://*"

    URLHAUS_ENABLED: bool = True
    URLHAUS_AUTH_KEY: str = ""
    VIRUSTOTAL_ENABLED: bool = False
    VIRUSTOTAL_API_KEY: str = ""

    FAST_SCAN_TIMEOUT_MS: int = 500
    LIVE_ENRICHMENT_TIMEOUT_SECONDS: int = 5
    CACHE_TTL_URLHAUS_SECONDS: int = 3600
    CACHE_TTL_VIRUSTOTAL_SECONDS: int = 43200
    CACHE_TTL_DNS_SECONDS: int = 900
    CACHE_TTL_WHOIS_SECONDS: int = 86400

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


settings = Settings()
