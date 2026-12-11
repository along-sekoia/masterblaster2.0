"""Database access: PostgreSQL 16 via SQLAlchemy 2.0 (asyncio + asyncpg). Schema changes go through Alembic.

Tenant isolation (row-level security)
-------------------------------------
Every scoped table carries ``customer_id`` and gets a policy ``USING (mb_customer_allowed(customer_id))`` (added per
table from
Phase 1, with ``FORCE ROW LEVEL SECURITY`` so the table owner is bound too). A session states what it may see:

* ``scoped_session(engine, customer_ids=[...])`` — partner users: only these customers
* ``scoped_session(engine, all_customers=True)`` — SOC staff and the worker

The values are set with ``SET LOCAL`` so they last only for that transaction. Application code checks access too;
RLS is the second line of defence so a missed filter can never leak another partner's rows.
"""
from __future__ import annotations

from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from uuid import UUID

from sqlalchemy import MetaData, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

NAMING = {  # deterministic constraint names keep Alembic autogenerate diffs clean
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)


def make_engine(url: str, **kw) -> AsyncEngine:
    return create_async_engine(url, pool_pre_ping=True, **kw)


def sessionmaker_for(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


@asynccontextmanager
async def scoped_session(engine: AsyncEngine, *, customer_ids: Iterable[UUID | str] | None = None,
                         all_customers: bool = False) -> AsyncIterator[AsyncSession]:
    """A transaction whose row visibility is limited by row-level security. Commits on success."""
    if not all_customers and customer_ids is None:
        raise ValueError("pass customer_ids=[...] or all_customers=True")
    ids = ",".join(str(UUID(str(s))) for s in (customer_ids or []))   # validated: only UUIDs reach the setting
    async with sessionmaker_for(engine)() as session:
        async with session.begin():
            await session.execute(text("SELECT set_config('mb.all_customers', :v, true)"),
                                  {"v": "on" if all_customers else "off"})
            await session.execute(text("SELECT set_config('mb.customer_ids', :v, true)"), {"v": ids})
            yield session


async def ping(engine: AsyncEngine) -> str:
    async with engine.connect() as conn:
        return (await conn.execute(text("SELECT version()"))).scalar_one()
