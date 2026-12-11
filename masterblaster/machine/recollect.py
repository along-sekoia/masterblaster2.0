"""Re-collection ("re-index"): rebuild one customer's collected context from a number of days back.

Needed when a mapping changes or a query / record kind joins a stream that is already collecting: normal collection
only reads forward. Counters add, so re-reading without clearing would double-count; and streams share tables
(a host's users come from log-ons, processes and sign-ins), so the rebuild is per customer, every stream at once:
clear the facts collection builds, set every stream's position back, let the context loop read again (the worker's
next tick; the streams stay due until caught up). BloodHound posture and changes already published are untouched;
derived facts (roles, summaries) are recomputed as the data comes back.
"""
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, update
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.core.access import AccessContext
from masterblaster.core.audit import record
from masterblaster.core.models import Customer
from masterblaster.scheduler.models import JobCheckpoint, ScheduledJob

from .collect import ALERT_STREAM, STREAMS
from .models import (
    HostAuthEdge,
    HostListener,
    HostProcessSeen,
    HostUserSeen,
    IdentityAccountChange,
    IdentityAppSeen,
    IdentityAsnSeen,
    IdentityAuthMethod,
    IdentityDeviceSeen,
    IdentityGroupChange,
    IdentityPlatformSeen,
    IdentityRisk,
    IdentityUaSeen,
    OAuthGrant,
    SiemAlert,
    SiemAlertAsset,
    SiemAlertLink,
    TelemetryWatermark,
)

COLLECTED = (HostProcessSeen, HostListener, HostUserSeen, HostAuthEdge, IdentityPlatformSeen, IdentityAsnSeen,
             IdentityUaSeen, IdentityAppSeen, IdentityDeviceSeen, IdentityAuthMethod, IdentityRisk, IdentityGroupChange,
             IdentityAccountChange, OAuthGrant, SiemAlertLink, SiemAlert, SiemAlertAsset)
MAX_DAYS = 90


async def recollect(session: AsyncSession, ctx: AccessContext, customer_id: uuid.UUID, days: float,
                    now: datetime | None = None) -> dict[str, int]:
    """Clear the customer's collected facts and start every stream again ``days`` back. Returns rows cleared."""
    ctx.require_soc_admin()
    customer = await session.get(Customer, customer_id)
    if customer is None:
        raise LookupError("customer not found")
    days = max(1.0, min(float(days), MAX_DAYS))
    now = now or datetime.now(UTC)
    cleared = {}
    for model in COLLECTED:
        cleared[model.__tablename__] = (await session.execute(
            delete(model).where(model.customer_id == customer_id))).rowcount or 0
    await session.execute(delete(TelemetryWatermark).where(TelemetryWatermark.customer_id == customer_id))
    since = (now - timedelta(days=days)).isoformat()
    for stream in [*map(str, STREAMS), ALERT_STREAM]:          # behind: due again at once until caught up
        session.add(TelemetryWatermark(customer_id=customer_id, stream=stream, last_count=0,
                                       cursor=json.dumps({"mode": "native", "since": since, "caught_up": False})))
    # half-finished work of the old positions is void; the collect job runs now (the worker is notified)
    await session.execute(delete(JobCheckpoint).where(JobCheckpoint.customer_id == customer_id,
                                                      JobCheckpoint.job_key == f"collect:{customer_id}"))
    await session.execute(update(ScheduledJob).where(ScheduledJob.job_key == f"collect:{customer_id}")
                          .values(next_run_at=now))
    record(session, ctx.actor, "recollect", "customer", customer_id, customer_id=customer_id,
           after={"days": days, "cleared": cleared})
    return cleared
