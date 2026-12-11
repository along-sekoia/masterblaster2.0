"""The durable schedule and the resume checkpoints (migration 0017, docs/SCHEDULER.md)."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from masterblaster.core.db import Base

JOB_KINDS = ("collect", "directory", "publish")


class ScheduledJob(Base):
    """One recurring job: a customer's collection, a directory source's pull, a customer's publishing. Runs when
    ``next_run_at`` has passed; a worker holds it with a lease it renews while running (an expired lease means the
    worker stopped: another claims it and the job resumes from its checkpoints)."""
    __tablename__ = "scheduled_job"
    __table_args__ = (
        CheckConstraint("kind IN ('collect', 'directory', 'publish')", name="kind_valid"),
        CheckConstraint("status IN ('idle', 'running')", name="status_valid"),
        Index("ix_scheduled_job_next_run_at", "next_run_at"),
    )

    job_key: Mapped[str] = mapped_column(String(80), primary_key=True)     # "<kind>:<customer or source id>"
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    customer_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"),
                                                   nullable=False, index=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenant.id", ondelete="CASCADE"),
                                                 nullable=False)
    source_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("customer_source.id",
                                                                                         ondelete="CASCADE"))
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(10), nullable=False, server_default="idle")
    lease_owner: Mapped[str | None] = mapped_column(String(120))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")   # consecutive failures
    resumed: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")    # takeovers after a stop
    last_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    last_result: Mapped[dict | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class JobCheckpoint(Base):
    """Work a job finished but has not committed yet (a SOL query's rows, page by page; a directory API answer):
    a job that stops is resumed from here instead of from the start. Cleared once its results are committed."""
    __tablename__ = "job_checkpoint"

    customer_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"),
                                                   primary_key=True)
    job_key: Mapped[str] = mapped_column(String(80), primary_key=True)
    scope: Mapped[str] = mapped_column(String(80), primary_key=True)    # what clears together (a stream, a pull)
    key: Mapped[str] = mapped_column(String(80), primary_key=True)      # the call (hash of the query / request)
    data: Mapped[dict] = mapped_column(JSONB, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class JobRun(Base):
    """One finished run of a job (measurement, migration 0019): how long it took, whether it succeeded, what it
    did (records, SOL runs / pages / splits, ...). Kept ``RUN_RETENTION`` (30 days)."""
    __tablename__ = "job_run"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    job_key: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    customer_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"),
                                                   nullable=False, index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    seconds: Mapped[float] = mapped_column(Float, nullable=False)
    ok: Mapped[bool] = mapped_column(Boolean, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    result: Mapped[dict | None] = mapped_column(JSONB)
