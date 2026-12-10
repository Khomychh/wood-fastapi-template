from pathlib import Path
from typing import Literal

from cryptography.fernet import Fernet
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Префікс усіх маршрутів API: фронтенд і API можна віддати з одного домену за проксі
API_PREFIX = "/api"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env")

    DEBUG: bool = False
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    LOG_JSON: bool = False  # JSON для проду, текст для розробки

    APP_NAME: str = "Wood"

    DATABASE_URL: str

    SECRET_KEY: SecretStr = Field(min_length=32)
    # Шифрує секрети MFA в БД
    MFA_ENCRYPTION_KEY: SecretStr

    GOOGLE_CLIENT_ID: str | None = None
    GOOGLE_CLIENT_SECRET: SecretStr | None = None

    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 30
    REFRESH_SESSION_MAX_DAYS: int = 90  # Абсолютна межа сесії
    # Скільки часу після пароля є на введення коду MFA
    MFA_TOKEN_EXPIRE_MINUTES: int = 5
    STAFF_REQUIRE_MFA: bool = True
    # False: самостійна реєстрація (пароль чи новий OAuth-акаунт) закрита.
    # Хто вже має акаунт, входить як раніше
    REGISTRATION_OPEN: bool = True

    ADMIN_ENABLED: bool = True
    # Сесія адмінки: без дій закінчується за IDLE, у будь-якому разі — за MAX
    ADMIN_SESSION_IDLE_MINUTES: int = 30
    ADMIN_SESSION_MAX_HOURS: int = 8

    VERIFY_EMAIL_TOKEN_EXPIRE_HOURS: int = 24
    RESET_PASSWORD_TOKEN_EXPIRE_MINUTES: int = 30
    # Запрошення можуть відкрити не одразу, тож живе довше за reset
    INVITE_TOKEN_EXPIRE_DAYS: int = 7

    FRONTEND_URL: str = "http://localhost:3000"
    # Де зберігаються лічильники rate limits. Пам'ять процесу - лише для одного процесу.
    # Кілька воркерів чи серверів: async+redis://host:6379
    RATE_LIMIT_STORAGE_URL: str = "async+memory://"

    EMAIL_FROM: str = "Wood <noreply@wood.local>"
    SMTP_HOST: str = "localhost"
    SMTP_PORT: int = 1025
    SMTP_USERNAME: str | None = None
    SMTP_PASSWORD: SecretStr | None = None
    SMTP_USE_TLS: bool = False  # TLS одразу, зазвичай порт 465
    SMTP_START_TLS: bool = False  # Перехід на TLS після з'єднання, зазвичай порт 587

    # Тека для завантажених файлів (аватари тощо). Відносний шлях - від теки запуску
    STORAGE_DIR: Path = Path("storage")

    # Ліміти для завантажених картинок (core/images.py)
    IMAGE_MAX_BYTES: int = 10 * 1024 * 1024
    # Захист від "бомб стиснення": маленький файл, що розпаковується в гігабайти
    IMAGE_MAX_PIXELS: int = 25_000_000

    @field_validator("MFA_ENCRYPTION_KEY")
    @classmethod
    def _check_fernet_key(cls, value: SecretStr) -> SecretStr:
        Fernet(value.get_secret_value())  # ValueError, якщо це не ключ Fernet
        return value


settings = Settings()
