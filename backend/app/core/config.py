"""Application configuration loaded strictly from server-side environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    """Server-side runtime configuration for CIPHERON."""

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    cipheron_app_name: str = "CIPHERON Security Gateway"
    cipheron_env: str = "development"
    cipheron_database_url: str = f"sqlite:///{(BACKEND_DIR / 'cipheron.db').as_posix()}"
    cipheron_cors_origins: List[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:4173",
            "http://127.0.0.1:4173",
        ]
    )
    cipheron_log_level: str = "INFO"

    # Request size, rate limiting & optional API key auth
    cipheron_api_key: str = ""
    cipheron_max_request_bytes: int = 262144  # 256 KB
    cipheron_rate_limit_enabled: bool = True
    cipheron_rate_limit_requests: int = 120
    cipheron_rate_limit_window_seconds: int = 60

    # Google Gemini Live LLM Configuration (server-side only)
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    cipheron_default_provider: str = "demo"

    # Optional server-side upstream LLM forwarding (never exposed to frontend)
    cipheron_upstream_base_url: str = "https://api.openai.com/v1"
    cipheron_upstream_api_key: str = ""
    cipheron_upstream_model: str = "gpt-4o-mini"
    cipheron_upstream_timeout_seconds: int = 20

    @property
    def gemini_configured(self) -> bool:
        return bool(self.gemini_api_key.strip())

    @property
    def upstream_configured(self) -> bool:
        return bool(self.cipheron_upstream_api_key.strip())


@lru_cache
def get_settings() -> Settings:
    return Settings()
