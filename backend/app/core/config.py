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
    enable_demo_login: bool | None = None

    database_url: str = "sqlite:///./promptshield.db"
    redis_url: str = ""
    rate_limit_rpm: int = 120
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    # Optional upstream LLM provider: "mock" | "gemini" | "openai" | "ollama"
    upstream_provider: str = "mock"
    upstream_timeout_seconds: float = 20.0
    upstream_fail_closed: bool = False
    max_prompt_chars: int = 8000
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1:8b"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def demo_login_enabled(self) -> bool:
        if self.enable_demo_login is not None:
            return self.enable_demo_login
        return self.environment.lower() != "production"

    def validate_runtime_settings(self) -> None:
        if self.environment.lower() == "production":
            insecure_defaults = {
                "dev-promptshield-change-me-in-production-secret-key",
                "change-me-in-production",
                "replace-with-a-strong-random-secret-key",
            }
            if self.jwt_secret_key in insecure_defaults or len(self.jwt_secret_key) < 32:
                raise ValueError(
                    "JWT_SECRET_KEY must be set to a strong random secret (>= 32 chars) in production."
                )


@lru_cache
def get_settings() -> Settings:
    return Settings()
