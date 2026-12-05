"""Centralized configuration for VoiceGuard AI supporting local and Docker modes."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parents[2]


def _env_bool(key: str, default: bool) -> bool:
    val = os.getenv(key)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


class Settings(BaseModel):
    app_name: str = "VoiceGuard AI"
    environment: str = Field(default_factory=lambda: os.getenv("VOICEGUARD_ENV", "local"))
    log_level: str = Field(default_factory=lambda: os.getenv("VOICEGUARD_LOG_LEVEL", "INFO"))

    # Persistence: local SQLite WAL or PostgreSQL
    database_url: str = Field(
        default_factory=lambda: os.getenv(
            "VOICEGUARD_DATABASE_URL",
            f"sqlite:///{(BASE_DIR / 'voiceguard_local.db').as_posix()}",
        )
    )

    # Queue backend: "local_async" (SQLite + asyncio pool) or "redis"
    queue_backend: Literal["local_async", "redis"] = Field(
        default_factory=lambda: os.getenv("VOICEGUARD_QUEUE_BACKEND", "local_async")  # type: ignore[arg-type]
    )
    redis_url: str = Field(default_factory=lambda: os.getenv("VOICEGUARD_REDIS_URL", "redis://localhost:6379/0"))
    worker_concurrency: int = Field(default_factory=lambda: int(os.getenv("VOICEGUARD_WORKER_CONCURRENCY", "4")))
    job_max_retries: int = Field(default_factory=lambda: int(os.getenv("VOICEGUARD_JOB_MAX_RETRIES", "3")))
    job_retry_backoff_sec: float = Field(default_factory=lambda: float(os.getenv("VOICEGUARD_RETRY_BACKOFF_SEC", "0.25")))

    # Policy config
    default_policy_path: Path = Field(
        default_factory=lambda: Path(
            os.getenv("VOICEGUARD_POLICY_PATH", str(BASE_DIR / "policies" / "default_policies.yaml"))
        )
    )

    # AI Analyzer settings
    ai_provider: Literal["local_fallback", "openai", "gemini", "simulated_failure"] = Field(
        default_factory=lambda: os.getenv("VOICEGUARD_AI_PROVIDER", "local_fallback")  # type: ignore[arg-type]
    )
    ai_escalation_mode: Literal["selective", "always", "never"] = Field(
        default_factory=lambda: os.getenv("VOICEGUARD_AI_ESCALATION_MODE", "selective")  # type: ignore[arg-type]
    )
    ai_timeout_sec: float = Field(default_factory=lambda: float(os.getenv("VOICEGUARD_AI_TIMEOUT_SEC", "5.0")))
    ai_circuit_breaker_threshold: int = Field(
        default_factory=lambda: int(os.getenv("VOICEGUARD_AI_CB_THRESHOLD", "5"))
    )
    ai_circuit_breaker_cooldown_sec: float = Field(
        default_factory=lambda: float(os.getenv("VOICEGUARD_AI_CB_COOLDOWN", "30.0"))
    )
    openai_api_key: str | None = Field(default_factory=lambda: os.getenv("OPENAI_API_KEY"))
    openai_model: str = Field(default_factory=lambda: os.getenv("VOICEGUARD_OPENAI_MODEL", "gpt-4o-mini"))
    gemini_api_key: str | None = Field(default_factory=lambda: os.getenv("GEMINI_API_KEY"))
    gemini_model: str = Field(default_factory=lambda: os.getenv("VOICEGUARD_GEMINI_MODEL", "gemini-2.0-flash"))

    # Security & Privacy
    mask_pii_in_storage: bool = Field(default_factory=lambda: _env_bool("VOICEGUARD_MASK_PII_IN_STORAGE", True))
    max_messages_per_call: int = Field(default_factory=lambda: int(os.getenv("VOICEGUARD_MAX_MESSAGES", "500")))
    max_message_chars: int = Field(default_factory=lambda: int(os.getenv("VOICEGUARD_MAX_MESSAGE_CHARS", "8000")))
    api_rate_limit_per_min: int = Field(default_factory=lambda: int(os.getenv("VOICEGUARD_RATE_LIMIT_PER_MIN", "6000")))

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def clear_settings_cache() -> None:
    get_settings.cache_clear()
