from functools import lru_cache
from pathlib import Path
from typing import List, Optional

from dotenv import load_dotenv
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(BACKEND_ROOT / ".env")


class Settings(BaseSettings):
    """Environment-driven application configuration."""

    app_name: str = Field(default="CYBER PATROL AI Backend", alias="APP_NAME")
    app_version: str = Field(default="1.0.0", alias="APP_VERSION")
    environment: str = Field(default="development", alias="ENVIRONMENT")
    api_v1_prefix: str = Field(default="/api/v1", alias="API_V1_PREFIX")
    database_url: str = Field(
        default=f"sqlite:///{(BACKEND_ROOT / 'cyber_patrol.db').as_posix()}",
        alias="DATABASE_URL",
    )
    cors_origins_raw: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173",
        alias="CORS_ORIGINS",
    )
    max_upload_size_mb: int = Field(default=10, alias="MAX_UPLOAD_SIZE_MB")
    upload_dir: str = Field(default="uploads", alias="UPLOAD_DIR")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")

    # Optional LLM provider configuration (OpenRouter-ready, disabled when key missing)
    llm_provider: str = Field(default="openrouter", alias="LLM_PROVIDER")
    openrouter_api_key: str = Field(default="", alias="OPENROUTER_API_KEY")
    openrouter_base_url: str = Field(default="https://openrouter.ai/api/v1", alias="OPENROUTER_BASE_URL")
    openrouter_model: str = Field(default="openai/gpt-4o-mini", alias="OPENROUTER_MODEL")
    llm_enabled: bool = Field(default=False, alias="LLM_ENABLED")
    llm_enabled_agents: str = Field(default="*", alias="LLM_ENABLED_AGENTS")
    llm_timeout_seconds: int = Field(default=15, alias="LLM_TIMEOUT_SECONDS")

    # Agent 4: Controlled Website Inspection, Domain Intelligence & Blacklist Configuration
    website_inspection_enabled: bool = Field(default=False, alias="WEBSITE_INSPECTION_ENABLED")
    website_domain_lookups_enabled: bool = Field(default=False, alias="WEBSITE_DOMAIN_LOOKUPS_ENABLED")
    website_blacklist_feeds_enabled: bool = Field(default=False, alias="WEBSITE_BLACKLIST_FEEDS_ENABLED")
    website_inspection_timeout_seconds: int = Field(default=12, alias="WEBSITE_INSPECTION_TIMEOUT_SECONDS")
    website_inspection_max_bytes: int = Field(default=5 * 1024 * 1024, alias="WEBSITE_INSPECTION_MAX_BYTES")
    website_inspection_max_requests: int = Field(default=40, alias="WEBSITE_INSPECTION_MAX_REQUESTS")
    playwright_executable_path: str = Field(default="", alias="PLAYWRIGHT_EXECUTABLE_PATH")
    virustotal_api_key: str = Field(default="", alias="VIRUSTOTAL_API_KEY")
    google_safe_browsing_api_key: str = Field(default="", alias="GOOGLE_SAFE_BROWSING_API_KEY")
    urlhaus_auth_key: str = Field(default="", alias="URLHAUS_AUTH_KEY")
    ipinfo_token: str = Field(default="", alias="IPINFO_TOKEN")
    website_risk_weights_json: str = Field(default="", alias="WEBSITE_RISK_WEIGHTS_JSON")
    payment_risk_weights_json: str = Field(default="", alias="PAYMENT_RISK_WEIGHTS_JSON")

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_ROOT / ".env"),
        extra="ignore",
        populate_by_name=True,
    )

    @property
    def cors_origins(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins_raw.split(",") if origin.strip()]

    @property
    def upload_path(self) -> Path:
        path = Path(self.upload_dir)
        if not path.is_absolute():
            path = BACKEND_ROOT / path
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def screenshot_evidence_path(self) -> Path:
        path = self.upload_path / "evidence_screenshots"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def get_website_risk_weights(self) -> dict:
        import json

        defaults = {
            "correlation_base": 15,
            "correlation_per_complaint": 5,
            "correlation_max": 35,
            "cross_district": 10,
            "single_complaint": 5,
            "multiple_paths": 5,
            "verified_blacklist_match": 35,
            "suspicious_redirect": 12,
            "login_or_credential_form": 15,
            "payment_collection_detected": 10,
            "newly_registered_domain": 15,
            "ssl_invalid_or_expired": 12,
        }
        if self.website_risk_weights_json:
            try:
                parsed = json.loads(self.website_risk_weights_json)
                if isinstance(parsed, dict):
                    for k, v in parsed.items():
                        if k in defaults and isinstance(v, (int, float)):
                            defaults[k] = int(v)
            except ValueError:
                pass
        return defaults

    def get_payment_risk_weights(self) -> dict:
        import json

        defaults = {
            "correlation_per_complaint": 10,
            "extra_correlation_bonus": 5,
            "correlation_max": 35,
            "cross_district": 10,
            "single_canonical_payment": 8,
            "loss_tier_low": 2,
            "loss_tier_medium": 4,
            "loss_tier_high": 7,
            "loss_tier_critical": 10,
            "exact_pattern_bonus": 8,
            "exact_pattern_max": 20,
            "multi_rail_bonus": 5,
            "multi_rail_max": 15,
            "similarity_bonus": 4,
            "similarity_max": 10,
            "anonymous_or_crypto_method": 8,
            "gateway_domain_mismatch": 10,
            "multiple_unrelated_payment_ids": 10,
            "unidentified_qr_or_plain_text": 6,
            "web_auth_with_payment": 8,
            "threshold_critical": 80,
            "threshold_high": 55,
            "threshold_medium": 25,
        }
        if self.payment_risk_weights_json:
            try:
                parsed = json.loads(self.payment_risk_weights_json)
                if isinstance(parsed, dict):
                    for k, v in parsed.items():
                        if k in defaults and isinstance(v, (int, float)):
                            defaults[k] = int(v)
            except ValueError:
                pass
        return defaults

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def enabled_llm_agents(self) -> List[str]:
        return [item.strip().lower() for item in self.llm_enabled_agents.split(",") if item.strip()]

    def is_llm_enabled_for(self, agent_key: Optional[str] = None) -> bool:
        if not self.is_llm_active:
            return False
        agents = self.enabled_llm_agents
        if not agents or "*" in agents or "all" in agents:
            return True
        if agent_key is None:
            return False
        return agent_key.strip().lower() in agents

    @property
    def is_llm_active(self) -> bool:
        return bool(self.llm_enabled and self.openrouter_api_key and self.openrouter_api_key.strip())


@lru_cache
def get_settings() -> Settings:
    return Settings()
