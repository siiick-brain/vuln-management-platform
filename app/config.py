from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: Literal["dev", "test", "demo", "prod"] = "dev"
    database_url: str = "sqlite+pysqlite:///./vmp.sqlite3"
    # Keys are 256-bit random values, so a keyed hash is enough at rest. The pepper
    # keeps a leaked database dump from being checked against guessed keys offline.
    api_key_pepper: SecretStr = SecretStr("")
    upload_max_bytes: int = Field(default=50 * 1024 * 1024, gt=0)
    upload_max_records: int = Field(default=200_000, gt=0)
    upload_max_depth: int = Field(default=64, gt=0)
    ingest_batch_size: int = Field(default=1000, gt=0)
    lock_timeout_ms: int = Field(default=5000, gt=0)


@lru_cache
def get_settings() -> Settings:
    return Settings()
