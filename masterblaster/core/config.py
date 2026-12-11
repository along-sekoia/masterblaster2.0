"""Runtime configuration.

Bootstrap secrets come from Docker secret files (``/run/secrets/<name>``) or, for local development and tests,
from environment variables. A variable ``FOO_FILE`` pointing at a file always wins over ``FOO``. SIEM credentials
and per-customer destination keys are NOT configured here: they are stored encrypted in the database and managed in
the GUI (see ``core.secrets``).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

SECRETS_DIR = Path(os.environ.get("MB_SECRETS_DIR", "/run/secrets"))


class ConfigError(RuntimeError):
    pass


def read_secret(name: str, *, env: str | None = None, required: bool = True) -> str | None:
    """Resolve a bootstrap secret: ``<ENV>_FILE`` > ``/run/secrets/<name>`` > ``<ENV>``."""
    env = env or name.upper()
    file_var = os.environ.get(f"{env}_FILE")
    candidates = [Path(file_var)] if file_var else []
    candidates.append(SECRETS_DIR / name)
    for path in candidates:
        if path.is_file():
            value = path.read_text(encoding="utf-8").strip()
            if value:
                return value
    value = os.environ.get(env, "").strip()
    if value:
        return value
    if required:
        raise ConfigError(f"Secret '{name}' is not set (looked for ${env}_FILE, {SECRETS_DIR / name}, ${env})")
    return None


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    return default if raw in (None, "") else raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_url: str
    app_secret_key: str
    encryption_keys: tuple[str, ...]      # first key encrypts; all keys decrypt (rotation)
    cookie_secure: bool
    environment: str


APP_DB_ROLE = "masterblaster_app"   # runtime role: NOT a superuser, so row-level security applies to it


def database_url(role: str = "app") -> str:
    """``role="app"``: the API/worker connection (masterblaster_app, bound by RLS).
    ``role="owner"``: schema owner, used only by migrations."""
    explicit = os.environ.get("MB_DATABASE_URL" if role == "app" else "MB_OWNER_DATABASE_URL")
    if explicit:
        return explicit
    host = os.environ.get("MB_POSTGRES_HOST", "db")
    db = os.environ.get("MB_POSTGRES_DB", "masterblaster")
    if role == "owner":
        user, password = "masterblaster", read_secret("postgres_password", env="MB_POSTGRES_PASSWORD")
    else:
        user, password = APP_DB_ROLE, read_secret("app_db_password", env="MB_APP_DB_PASSWORD")
    return f"postgresql+asyncpg://{user}:{password}@{host}:5432/{db}"


def load_settings() -> Settings:
    url = database_url("app")
    keys_raw = read_secret("encryption_keys", env="MB_ENCRYPTION_KEYS")
    keys = tuple(k.strip() for k in keys_raw.replace(",", "\n").splitlines() if k.strip())
    if not keys:
        raise ConfigError("encryption_keys must contain at least one key")
    return Settings(
        database_url=url,
        app_secret_key=read_secret("app_secret_key", env="MB_APP_SECRET_KEY"),
        encryption_keys=keys,
        cookie_secure=_bool("MB_COOKIE_SECURE", True),
        environment=os.environ.get("MB_ENVIRONMENT", "production"),
    )
