from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration loaded from the environment and an optional .env file."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    mongodb_uri: str = "mongodb://mongodb:27017"
    database_name: str = "thread_trace"
    backend_port: int = 8000
    upload_directory: str = "/tmp/thread-trace/uploads"
    max_upload_size: int = 104857600
    max_extracted_size: int = 262144000
    max_archive_entries: int = 5000
    max_compression_ratio: float = 100.0
    max_entry_size: int = 52428800
    cors_origins: str = "http://localhost:3000"
    repository_backend: Literal["mongodb", "memory"] = "mongodb"
    scanner_mode: Literal["production", "mock"] = "production"
    scan_inline: bool = False
    scan_timeout_seconds: int = 300
    max_concurrent_scans: int = 2
    ai_enabled: bool = True
    ai_api_key: str | None = None
    ai_model: str | None = None
    ai_base_url: str = "https://api.openai.com/v1"
    ai_timeout_seconds: float = 20.0
    max_ai_findings: int = 20
    log_level: str = "INFO"
    mongodb_timeout_ms: int = Field(default=2000, ge=200)

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def resolved_ai_model(self) -> str:
        model = (self.ai_model or "").strip()
        return model or "gpt-4o-mini"

    @property
    def resolved_ai_api_key(self) -> str:
        return (self.ai_api_key or "").strip()


settings = Settings()
