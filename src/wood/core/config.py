from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env")

    DEBUG: bool = False
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    LOG_JSON: bool = False  # JSON для проду, текст для розробки

    DATABASE_URL: str

    SECRET_KEY: SecretStr = Field(min_length=32)

    GOOGLE_CLIENT_ID: str | None = None
    GOOGLE_CLIENT_SECRET: SecretStr | None = None

    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 30
    REFRESH_SESSION_MAX_DAYS: int = 90  # Абсолютна межа сесії

    VERIFY_EMAIL_TOKEN_EXPIRE_HOURS: int = 24
    RESET_PASSWORD_TOKEN_EXPIRE_MINUTES: int = 30

    FRONTEND_URL: str = "http://localhost:3000"
    # Де зберігаються лічильники rate limits. Пам'ять процесу - лише для одного процесу.
    # Кілька воркерів чи серверів: async+redis://host:6379 (потрібен limits[async-redis])
    RATE_LIMIT_STORAGE_URL: str = "async+memory://"

    EMAIL_FROM: str = "Wood <noreply@wood.local>"
    SMTP_HOST: str = "localhost"
    SMTP_PORT: int = 1025
    SMTP_USERNAME: str | None = None
    SMTP_PASSWORD: SecretStr | None = None
    SMTP_USE_TLS: bool = False  # TLS одразу, зазвичай порт 465
    SMTP_START_TLS: bool = False  # Перехід на TLS після з'єднання, зазвичай порт 587


settings = Settings()
