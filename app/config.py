"""Centralized application configuration for TRACE."""

import os
import secrets
from functools import lru_cache

from pydantic import BaseModel, Field


class Settings(BaseModel):
    app_name: str = "TRACE"
    app_descriptor: str = "Intelligent Recovery Network"
    app_env: str = Field(default_factory=lambda: os.getenv("APP_ENV", "development"))
    port: int = Field(default_factory=lambda: int(os.getenv("PORT", "8080")))

    # Generated ephemeral fallback for local dev/test if env not set; set explicitly in prod
    session_secret: str = Field(
        default_factory=lambda: os.getenv("TRACE_SESSION_SECRET") or secrets.token_hex(32)
    )
    enable_demo: bool = Field(
        default_factory=lambda: os.getenv("TRACE_ENABLE_DEMO", "true").lower() == "true"
    )

    # Google Gemini configuration
    gemini_api_key: str = Field(default_factory=lambda: os.getenv("GEMINI_API_KEY", "").strip())
    gemini_model: str = Field(default_factory=lambda: os.getenv("GEMINI_MODEL", "gemini-2.5-flash"))
    gemini_timeout_seconds: float = 12.0
    max_ai_candidates: int = 5

    # Google Firestore configuration
    storage_backend: str = Field(
        default_factory=lambda: os.getenv("TRACE_STORAGE_BACKEND", "auto").lower()
    )
    gcp_project_id: str = Field(default_factory=lambda: os.getenv("GCP_PROJECT_ID", "").strip())
    firestore_database: str = Field(
        default_factory=lambda: os.getenv("FIRESTORE_DATABASE", "(default)")
    )

    # Security & limits
    max_upload_bytes: int = 4 * 1024 * 1024
    max_image_dimension: int = 4096
    max_verification_attempts: int = 3
    max_handover_attempts: int = 5
    collection_code_ttl_hours: int = 24
    session_ttl_hours: int = 24


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    from dotenv import load_dotenv

    load_dotenv(override=False)
    return Settings()
