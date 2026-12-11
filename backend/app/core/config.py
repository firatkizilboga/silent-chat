from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    PROJECT_NAME: str
    SECRET_KEY: str
    ALGORITHM: str
    ACCESS_TOKEN_EXPIRE_MINUTES: int
    FILE_RETENTION_HOURS: int = 48
    FILE_CLEANUP_INTERVAL_SECONDS: int = 3600
    VAPID_PUBLIC_KEY: Optional[str] = None
    VAPID_PRIVATE_KEY: Optional[str] = None
    VAPID_SUBJECT: str = "mailto:noreply@firatkizilboga.com"

    model_config = SettingsConfigDict(env_file=".env")

settings = Settings()
