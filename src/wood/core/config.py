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


settings = Settings()
