from typing import Optional

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Vigil"
    app_description: str = "AI-assisted application security assessment platform"
    app_version: str = "0.1.0"

    # Scanner settings
    semgrep_timeout: int = 60
    semgrep_ruleset: str = "p/python"
    semgrep_path: str = "semgrep"

    # Dependency scanner settings
    pip_audit_timeout: int = 120
    pip_audit_path: str = "pip-audit"

    # LLM Advisory settings (OpenRouter)
    openrouter_api_key: Optional[str] = None
    openrouter_model: str = "openai/gpt-4o-mini"
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    openrouter_timeout: int = 30
    llm_max_snippet_chars: int = 4000
    llm_redact_hex: bool = False

    # Runtime assessment planner settings
    allow_local_targets: bool = False

    # API access control
    api_key: Optional[SecretStr] = None

    # MongoDB connection settings
    mongodb_uri: SecretStr = SecretStr("mongodb://localhost:27017")
    mongodb_database: str = "vigil_db"
    mongodb_server_selection_timeout_ms: int = Field(default=5000, gt=0, le=30000)
    mongodb_connect_timeout_ms: int = Field(default=5000, gt=0, le=30000)

    @field_validator("api_key")
    @classmethod
    def validate_api_key(cls, value: Optional[SecretStr]) -> Optional[SecretStr]:
        if value is not None and len(value.get_secret_value()) < 32:
            raise ValueError("VIGIL_API_KEY must contain at least 32 characters.")
        return value

    model_config = SettingsConfigDict(
        env_prefix="VIGIL_",
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()


