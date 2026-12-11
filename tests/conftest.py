import os
from urllib.parse import urlsplit, urlunsplit

import pytest

from masterblaster.core.config import APP_DB_ROLE


def pytest_collection_modifyitems(config, items):
    """The Elastic connector is ON HOLD (2026-11-20: development focuses on Sekoia). Its tests (marker ``elastic``)
    are skipped unless MB_TEST_ELASTIC_RESUME=1. Tests covering both SIEMs, and the SIEM-agnostic architecture
    check, still run."""
    if os.environ.get("MB_TEST_ELASTIC_RESUME") == "1":
        return
    skip = pytest.mark.skip(reason="Elastic connector on hold (set MB_TEST_ELASTIC_RESUME=1 to run)")
    for item in items:
        if "elastic" in item.keywords:
            item.add_marker(skip)


def _owner_url() -> str | None:
    return os.environ.get("MB_TEST_DATABASE_URL")


def _app_url(owner_url: str) -> str:
    parts = urlsplit(owner_url)
    host = parts.hostname + (f":{parts.port}" if parts.port else "")
    netloc = f"{APP_DB_ROLE}:{os.environ['MB_APP_DB_PASSWORD']}@{host}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


@pytest.fixture(scope="session")
def db_urls():
    owner = _owner_url()
    if not owner:
        pytest.skip("MB_TEST_DATABASE_URL not set (database tests skipped)")
    os.environ.setdefault("MB_APP_DB_PASSWORD", "apptest-password")
    return {"owner": owner, "app": _app_url(owner)}


TABLES = ("tenant, partner, app_user, audit_log, customer, person, host, identity, application, alias, known_address, "
          "entity_label, access_rule, context_item, change_request, api_token")


@pytest.fixture
async def engines(migrated):
    """Owner + runtime-role engines on a clean database (TRUNCATE is not subject to row-level security)."""
    from sqlalchemy import text

    from masterblaster.core.db import make_engine

    owner, app = make_engine(migrated["owner"]), make_engine(migrated["app"])
    async with owner.begin() as conn:
        await conn.execute(text(f"TRUNCATE {TABLES} RESTART IDENTITY CASCADE"))
    yield {"owner": owner, "app": app}
    await owner.dispose()
    await app.dispose()


@pytest.fixture
def box():
    from masterblaster.core.secrets import SecretBox

    return SecretBox([SecretBox.generate_key()])


@pytest.fixture(scope="session")
def migrated(db_urls):
    from alembic import command
    from alembic.config import Config

    os.environ["MB_OWNER_DATABASE_URL"] = db_urls["owner"]
    cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(os.path.dirname(__file__), "..", "migrations"))
    command.upgrade(cfg, "head")
    return db_urls
