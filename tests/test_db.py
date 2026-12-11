"""Database foundations, against a real PostgreSQL (skipped without MB_TEST_DATABASE_URL)."""
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from masterblaster.core.db import make_engine, ping, scoped_session

pytestmark = pytest.mark.db

A, B = uuid.uuid4(), uuid.uuid4()


async def test_migrations_and_app_role(migrated):
    owner, app = make_engine(migrated["owner"]), make_engine(migrated["app"])
    try:
        assert "PostgreSQL 16" in await ping(app)
        async with app.connect() as conn:
            rolsuper, rolbypass = (await conn.execute(text(
                "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"))).one()
            assert (rolsuper, rolbypass) == (False, False), "runtime role must be bound by row-level security"
            gen = (await conn.execute(text("SELECT value FROM schema_info WHERE key = 'generation'"))).scalar_one()
            assert gen == "2"
            exts = set((await conn.execute(text("SELECT extname FROM pg_extension"))).scalars())
            assert {"pg_trgm", "pgcrypto"} <= exts
    finally:
        await owner.dispose()
        await app.dispose()


async def test_row_level_security_isolates_customers(migrated):
    owner, app = make_engine(migrated["owner"]), make_engine(migrated["app"])
    table = f"rls_probe_{uuid.uuid4().hex[:8]}"
    try:
        async with owner.begin() as conn:
            await conn.execute(text(f"CREATE TABLE {table} (customer_id uuid NOT NULL, v text)"))
            await conn.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
            await conn.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
            await conn.execute(text(f"CREATE POLICY customer_isolation ON {table} "
                                    "USING (mb_customer_allowed(customer_id)) "
                                    "WITH CHECK (mb_customer_allowed(customer_id))"))
        async with scoped_session(owner, all_customers=True) as s:
            await s.execute(text(f"INSERT INTO {table} VALUES (:a, 'partner A'), (:b, 'partner B')"),
                            {"a": A, "b": B})

        async with scoped_session(app, customer_ids=[A]) as s:
            rows = (await s.execute(text(f"SELECT v FROM {table}"))).scalars().all()
            assert rows == ["partner A"]
            with pytest.raises(DBAPIError):  # row-level security rejects writing into a customer it cannot see
                await s.execute(text(f"INSERT INTO {table} VALUES (:b, 'smuggled')"), {"b": B})

        async with scoped_session(app, all_customers=True) as s:
            assert len((await s.execute(text(f"SELECT v FROM {table}"))).all()) == 2

        async with app.connect() as conn:   # no customer declared at all -> sees nothing
            assert (await conn.execute(text(f"SELECT count(*) FROM {table}"))).scalar_one() == 0

        with pytest.raises(ValueError):
            async with scoped_session(app):
                pass
    finally:
        async with owner.begin() as conn:
            await conn.execute(text(f"DROP TABLE IF EXISTS {table}"))
        await owner.dispose()
        await app.dispose()
