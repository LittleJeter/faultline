from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FAULTLINE_", env_file=".env", extra="ignore")

    app_name: str = "Faultline"
    env: str = "development"
    database_url: str = f"sqlite:///{BACKEND_DIR / 'faultline.db'}"
    max_upload_mb: int = 5
    max_hops: int = 4
    max_paths_per_start: int = 12
    cors_origins: str = (
        "http://localhost:5174,http://127.0.0.1:5174,http://localhost:3010,http://127.0.0.1:3010,http://127.0.0.1:8010"
    )
    rules_dir: Path = BACKEND_DIR / "detections" / "rules"
    require_auth: bool = False
    api_keys_json: str = ""
    rate_limit_per_minute: int = 120

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
