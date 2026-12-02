"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for AHS Inspector backend."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    default_locale: str = "en"
    supported_locales: str = "en,it"
    max_upload_mb: int = 250

    # Phase 3 - Optional AI Diagnostics
    enable_ai_diagnostics: bool = False
    ai_provider: str = "ollama"
    ai_base_url: str = "http://host.docker.internal:11434"
    ai_model: str = "llama3.1"
    ai_api_key: str = ""
    ai_max_events: int = 40
    ai_max_chars: int = 12000

    @property
    def max_upload_bytes(self) -> int:
        return max(1, self.max_upload_mb) * 1024 * 1024

    @property
    def locales_list(self) -> list[str]:
        return [loc.strip() for loc in self.supported_locales.split(",") if loc.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
