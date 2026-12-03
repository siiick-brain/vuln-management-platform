import os
from functools import lru_cache
from typing import Literal, Self

from pydantic import Field, SecretStr, model_validator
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
    feeds_dir: str = "data/feeds"
    retention_raw_days: int = Field(default=90, gt=0)
    retention_evidence_days: int = Field(default=730, gt=0)
    score_version: str = "2026.1"
    score_weights: dict[str, float] = {
        "severity": 0.35,
        "epss": 0.20,
        "kev": 0.15,
        "asset_criticality": 0.15,
        "exposure": 0.10,
        "data_sensitivity": 0.05,
    }

    @model_validator(mode="after")
    def _no_fault_injection_outside_demo(self) -> Self:
        # A fault hook kills the apply worker on purpose; in production that is an outage.
        faults = sorted(k for k in os.environ if k.upper().startswith("FAULT_"))
        if faults and self.app_env not in ("demo", "test"):
            raise ValueError(f"{', '.join(faults)} set while APP_ENV is {self.app_env}")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
