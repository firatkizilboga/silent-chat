from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    PROJECT_NAME: str
    SECRET_KEY: str
    ALGORITHM: str
    ACCESS_TOKEN_EXPIRE_MINUTES: int
    FILE_RETENTION_HOURS: int = 48
    FILE_CLEANUP_INTERVAL_SECONDS: int = 3600

    model_config = SettingsConfigDict(env_file=".env")

settings = Settings()
