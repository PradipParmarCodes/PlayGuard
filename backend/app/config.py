from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    database_url: str = "postgresql+psycopg://playguard:change-this-local-password@localhost:5432/playguard"
    google_play_service_account_file: str | None = None
    google_play_service_account_json_b64: str | None = None
    secrets_dir: str = str(BACKEND_DIR / ".secrets")
    frontend_url: str | None = None
    enable_auto_watch: bool = True
    enable_mac_desktop_notify: bool = True
    auth_secret: str = "change-this-playguard-auth-secret"
    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str | None = None
    openai_api_key: str | None = None
    openai_review_model: str = "gpt-5-mini"

    model_config = SettingsConfigDict(env_file=str(BACKEND_DIR / ".env"), extra="ignore")


settings = Settings()
