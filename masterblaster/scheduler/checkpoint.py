"""Resume checkpoints (docs/SCHEDULER.md, "Resume"): work a job has finished but not committed yet.

A job sets the current store (a context variable, so it follows the work into ``asyncio.to_thread``); the code that
talks to a SIEM or a directory API saves each answer as it arrives and, on a rerun, takes it back instead of asking
again. Examples: a SOL query's run id and the pages read so far (a query stopped on page 3 resumes on page 4, or
re-runs if the SIEM dropped it); each BloodHound API answer of a pull. A store is cleared once its results are
committed (a window's facts saved, a snapshot applied), so a checkpoint never outlives the work it protects.

Sync callers (connector code, in worker threads) use ``get`` / ``put``; they hop to the event loop that owns the
database. Without a current store (tests, the API, one-off runs) nothing is saved and nothing changes.
"""
from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine

from masterblaster.core.db import scoped_session

from .models import JobCheckpoint

MAX_AGE = timedelta(days=7)          # an abandoned checkpoint (its job deleted, its window never retried) is purged
_current: contextvars.ContextVar[CheckpointStore | None] = contextvars.ContextVar("mb_checkpoint", default=None)


def key_of(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, default=str, sort_keys=True).encode()).hexdigest()[:64]


class CheckpointStore:
    def __init__(self, engine: AsyncEngine, customer_id: uuid.UUID, job_key: str, scope: str,
                 loop: asyncio.AbstractEventLoop | None = None):
        self.engine, self.customer_id, self.job_key, self.scope = engine, customer_id, job_key, scope
        self.loop = loop or asyncio.get_running_loop()
        self.hits = 0                    # answers taken from the checkpoint (resumed work), for the job's result

    # --- async (the job's own coroutine) --------------------------------------------------------------------------
    async def aget(self, key: str) -> dict | None:
        async with scoped_session(self.engine, customer_ids=[self.customer_id]) as s:
            return await s.scalar(select(JobCheckpoint.data).where(
                JobCheckpoint.customer_id == self.customer_id, JobCheckpoint.job_key == self.job_key,
                JobCheckpoint.scope == self.scope, JobCheckpoint.key == key))

    async def aput(self, key: str, data: dict) -> None:
        values = {"customer_id": self.customer_id, "job_key": self.job_key, "scope": self.scope, "key": key,
                  "data": data, "updated_at": datetime.now(UTC)}
        stmt = insert(JobCheckpoint).values(**values)
        async with scoped_session(self.engine, customer_ids=[self.customer_id]) as s:
            await s.execute(stmt.on_conflict_do_update(index_elements=["customer_id", "job_key", "scope", "key"],
                                                       set_={"data": stmt.excluded.data,
                                                             "updated_at": stmt.excluded.updated_at}))

    async def clear(self) -> None:
        """The scope's results are committed: nothing left to resume."""
        async with scoped_session(self.engine, customer_ids=[self.customer_id]) as s:
            await s.execute(delete(JobCheckpoint).where(
                JobCheckpoint.customer_id == self.customer_id, JobCheckpoint.job_key == self.job_key,
                JobCheckpoint.scope == self.scope))

    # --- sync (connector code running in a worker thread) ---------------------------------------------------------
    def _call(self, coro):
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is self.loop:         # called on the loop itself: cannot block on it (no store in that case)
            coro.close()
            raise RuntimeError("checkpoint store used from the event loop thread; use aget / aput")
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout=60)

    def get(self, key: str) -> dict | None:
        data = self._call(self.aget(key))
        if data is not None:
            self.hits += 1
        return data

    def put(self, key: str, data: dict) -> None:
        self._call(self.aput(key, data))


def current() -> CheckpointStore | None:
    """The store of the work running now, or None (then nothing is saved)."""
    return _current.get()


@contextmanager
def using(store: CheckpointStore | None):
    token = _current.set(store)
    try:
        yield store
    finally:
        _current.reset(token)


async def purge_stale(engine: AsyncEngine, now: datetime | None = None) -> int:
    now = now or datetime.now(UTC)
    async with scoped_session(engine, all_customers=True) as s:
        res = await s.execute(delete(JobCheckpoint).where(JobCheckpoint.updated_at < now - MAX_AGE))
        return res.rowcount or 0
