"""Centralized application configuration.

All secrets are read from the environment (or a mounted secrets file in
production, e.g. Docker/K8s secrets or a cloud secrets manager). Nothing
sensitive is hardcoded or committed to source control.
"""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    # --- Core service ---
    environment: str = "development"
    api_v1_prefix: str = "/api/v1"

    # --- Database ---
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/phishing_triage"

    # --- Redis / Celery ---
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"

    # --- Threat intel vendors ---
    virustotal_api_key: str = ""
    urlscan_api_key: str = ""
    abuseipdb_api_key: str = ""
    hybrid_analysis_api_key: str = ""

    # --- LLM ---
    anthropic_api_key: str = ""
    llm_model_fast: str = "claude-haiku-4-5-20251001"
    llm_model_escalation: str = "claude-sonnet-5"

    # --- Microsoft Graph (per-tenant registrations override these at runtime) ---
    ms_graph_client_id: str = ""
    ms_graph_client_secret: str = ""
    ms_graph_tenant_id: str = ""

    # --- Google Workspace ---
    google_service_account_json: str = ""

    # --- Risk score tiering thresholds (kept configurable, not hardcoded) ---
    threshold_suspicious: int = 40
    threshold_malicious: int = 75

    # --- Rate limiting ---
    virustotal_requests_per_minute: int = 4
    urlscan_requests_per_minute: int = 60


@lru_cache
def get_settings() -> Settings:
    """Cached settings singleton so env parsing only happens once per process."""
    return Settings()
