"""Alembic environment (async). URL from masterblaster.core.config, never from alembic.ini."""
from __future__ import annotations

import asyncio
import os

from alembic import context
from sqlalchemy.ext.asyncio import create_async_engine

import masterblaster.business.models  # noqa: F401  (register every table for autogenerate)
import masterblaster.core.models  # noqa: F401
import masterblaster.machine.models  # noqa: F401
import masterblaster.publish.models  # noqa: F401
import masterblaster.scheduler.models  # noqa: F401
import masterblaster.sources.models  # noqa: F401
from masterblaster.core.db import Base

config = context.config
target_metadata = Base.metadata


def include_object(obj, name, type_, reflected, compare_to):
    """schema_info is created by the baseline migration with raw SQL and has no model: never autogenerate a drop."""
    return not (type_ == "table" and name == "schema_info")


def _url() -> str:
    """Migrations always run as the schema owner, never as the runtime app role."""
    from masterblaster.core.config import database_url

    return os.environ.get("MB_OWNER_DATABASE_URL") or database_url("owner")


def run_migrations_offline() -> None:
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True, compare_type=True,
                      include_object=include_object)
    with context.begin_transaction():
        context.run_migrations()


def _do_run(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True,
                      include_object=include_object)
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    engine = create_async_engine(_url())
    async with engine.connect() as connection:
        await connection.run_sync(_do_run)
    await engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
