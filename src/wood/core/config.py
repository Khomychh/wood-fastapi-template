from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env")

    DEBUG: bool = False

    DATABASE_URL: str

    SECRET_KEY: SecretStr
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 30
    REFRESH_SESSION_MAX_DAYS: int = 90  # Абсолютна межа сесії

    GOOGLE_CLIENT_ID: str | None = None

    FRONTEND_URL: str = "http://localhost:3000"
    VERIFY_EMAIL_TOKEN_EXPIRE_HOURS: int = 24

    EMAIL_FROM: str = "Wood <noreply@wood.local>"
    SMTP_HOST: str = "localhost"
    SMTP_PORT: int = 1025
    SMTP_USERNAME: str | None = None
    SMTP_PASSWORD: SecretStr | None = None
    SMTP_USE_TLS: bool = False  # TLS одразу, зазвичай порт 465
    SMTP_START_TLS: bool = False  # Перехід на TLS після з'єднання, зазвичай порт 587


settings = Settings()
