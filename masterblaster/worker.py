"""Background worker: the scheduler (masterblaster/scheduler, docs/SCHEDULER.md).

It sleeps until the next job is due and wakes on a database notification when something moves a job (a user edit,
a finished collection, a re-collection, "run now") or the configuration changes. Jobs: each customer's collection
(telemetry streams and SIEM alerts, every context interval), each directory source's pull (BloodHound), each
customer's publishing (when its context changed, a user edited it, or a timed event comes up). Jobs hold leases (a
stopped worker's jobs are taken over), resume from checkpoints, and retry with back-off.

Settings: ``MB_WORKER_CONCURRENCY`` (jobs at a time, 4), ``MB_WORKER_TENANT`` (claim only this tenant's jobs: one
worker per tenant isolates tenants), ``MB_JOB_SLICE_SECONDS`` / ``MB_JOB_LEASE_SECONDS`` / ``MB_JOB_TIMEOUT_SECONDS``.
All SIEM access goes through connectors; nothing is sent unless the tenant's platform writes AND sending are on.
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal
import uuid
from concurrent.futures import ThreadPoolExecutor

from masterblaster.core.config import load_settings
from masterblaster.core.db import make_engine, ping
from masterblaster.core.secrets import SecretBox
from masterblaster.scheduler.service import Scheduler

log = logging.getLogger("masterblaster.worker")
THREADS_PER_JOB = 24      # 5 stream pipes x parallel SOL queries (3) + 8 alert asset lookups + headroom


async def run(stop: asyncio.Event) -> None:
    settings = load_settings()
    engine = make_engine(settings.database_url)
    box = SecretBox(settings.encryption_keys)
    tenant = os.environ.get("MB_WORKER_TENANT") or None
    try:
        while not stop.is_set():              # the database may not be up yet when the container starts
            try:
                await ping(engine)
                break
            except Exception as exc:  # noqa: BLE001 - wait for the database
                log.warning("worker: database not reachable (%s); retrying in 5 s", exc)
                await asyncio.sleep(5)
        concurrency = int(os.environ.get("MB_WORKER_CONCURRENCY", "4"))
        # every SIEM / directory call runs on a thread: a pool sized to the jobs (not Python's CPU-based default)
        # keeps the real ceiling explicit: per job its stream pipes, their parallel queries and the alert lookups
        asyncio.get_running_loop().set_default_executor(
            ThreadPoolExecutor(max_workers=concurrency * THREADS_PER_JOB, thread_name_prefix="mb-io"))
        scheduler = Scheduler(engine, box, settings.database_url, concurrency=concurrency,
                              tenant_id=uuid.UUID(tenant) if tenant else None)
        await scheduler.run(stop)
    finally:
        await engine.dispose()
        log.info("worker stopped")


def main() -> None:
    logging.basicConfig(level=os.environ.get("MB_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    stop = asyncio.Event()

    async def runner():
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        await run(stop)

    asyncio.run(runner())


if __name__ == "__main__":
    main()
