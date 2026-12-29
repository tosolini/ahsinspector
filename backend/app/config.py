"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
import threading
from urllib.parse import urlparse

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for AHS Inspector backend."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    default_locale: str = "en"
    supported_locales: str = "en,it"
    max_upload_mb: int = 250

    # Optional Tauri Desktop standalone mode
    desktop_mode: bool = Field(
        default=False,
        validation_alias=AliasChoices("AHS_DESKTOP_MODE", "desktop_mode"),
    )
    session_token: str = Field(
        default="",
        validation_alias=AliasChoices("AHS_SESSION_TOKEN", "session_token"),
    )

    # Phase 3 - Optional AI Diagnostics
    enable_ai_diagnostics: bool = False
    ai_provider: str = "ollama"
    ai_base_url: str = "http://host.docker.internal:11434"
    ai_allowed_hosts: str = ""
    ai_model: str = "llama3.1"
    ai_api_key: str = ""
    ai_max_events: int = 40
    ai_max_chars: int = 12000

    # Optional Live SNMP Verification & Reconciliation Wizard
    enable_snmp_check: bool = False
    snmp_allowed_cidrs: str = ""
    snmp_allowed_hosts: str = ""
    snmp_blocked_cidrs: str = ""
    snmp_community: str = "public"
    snmp_default_port: int = 161
    snmp_timeout_seconds: float = 3.0
    snmp_max_retries: int = 1
    snmp_max_walk_rows: int = 250

    @property
    def max_upload_bytes(self) -> int:
        return max(1, self.max_upload_mb) * 1024 * 1024

    @property
    def locales_list(self) -> list[str]:
        return [loc.strip() for loc in self.supported_locales.split(",") if loc.strip()]

    @property
    def ai_allowed_hosts_set(self) -> set[str]:
        hosts = {"host.docker.internal", "localhost", "127.0.0.1", "api.openai.com"}
        configured = urlparse(self.ai_base_url.strip()).hostname
        if configured:
            hosts.add(configured.lower())
        for raw in self.ai_allowed_hosts.split(","):
            h = raw.strip().lower()
            if h:
                hosts.add(h)
        return hosts


@lru_cache
def get_settings() -> Settings:
    return Settings()


_runtime_lock = threading.Lock()
_desktop_overrides: dict[str, bool] = {}


def get_effective_ai_enabled(settings: Settings | None = None) -> bool:
    """Return effective AI Diagnostics flag (runtime override only in desktop mode)."""
    s = settings or get_settings()
    if not s.desktop_mode:
        return s.enable_ai_diagnostics
    with _runtime_lock:
        return _desktop_overrides.get("ai_enabled", s.enable_ai_diagnostics)


def get_effective_snmp_enabled(settings: Settings | None = None) -> bool:
    """Return effective SNMP Check flag (runtime override only in desktop mode)."""
    s = settings or get_settings()
    if not s.desktop_mode:
        return s.enable_snmp_check
    with _runtime_lock:
        return _desktop_overrides.get("snmp_enabled", s.enable_snmp_check)


def set_desktop_overrides(
    *,
    ai_enabled: bool | None = None,
    snmp_enabled: bool | None = None,
) -> dict[str, bool]:
    """Update thread-safe in-memory desktop feature toggles without mutating .env."""
    s = get_settings()
    with _runtime_lock:
        if ai_enabled is not None:
            _desktop_overrides["ai_enabled"] = bool(ai_enabled)
        if snmp_enabled is not None:
            _desktop_overrides["snmp_enabled"] = bool(snmp_enabled)
        return {
            "ai_enabled": _desktop_overrides.get("ai_enabled", s.enable_ai_diagnostics),
            "snmp_enabled": _desktop_overrides.get("snmp_enabled", s.enable_snmp_check),
        }


def reset_desktop_overrides() -> None:
    """Clear in-memory desktop feature toggles (primarily for tests)."""
    with _runtime_lock:
        _desktop_overrides.clear()
