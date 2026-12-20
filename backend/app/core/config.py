from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "PromptShield LLM Firewall"
    app_version: str = "1.0.0"
    environment: str = "development"
    debug: bool = False

    jwt_secret_key: str = "dev-promptshield-change-me-in-production-secret-key"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60 * 24

    database_url: str = "sqlite:///./promptshield.db"
    redis_url: str = ""
    rate_limit_rpm: int = 120
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    # Optional upstream LLM provider: "mock" | "gemini" | "openai" | "ollama"
    upstream_provider: str = "mock"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1:8b"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
