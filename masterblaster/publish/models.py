"""Publish tables (migration 0004). All scoped and row-secured; the worker uses an all-customer system session."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy import Identity as IdentityColumn
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from masterblaster.core.db import Base


def _customer_fk(primary_key: bool = False) -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"), nullable=False,
                         primary_key=primary_key, index=not primary_key)


class CustomerDestination(Base):
    """Where a customer's context is delivered in its SIEM (from connector.apply). ``secret`` is encrypted."""
    __tablename__ = "customer_destination"

    customer_id: Mapped[uuid.UUID] = _customer_fk(primary_key=True)
    reference: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    secret_encrypted: Mapped[str | None] = mapped_column(Text)
    provisioned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    provisioned_by: Mapped[str | None] = mapped_column(String(320))


class PublishedRecord(Base):
    """What the SIEM was last told about one record (drives deltas, revokes and tombstones)."""
    __tablename__ = "published_record"

    customer_id: Mapped[uuid.UUID] = _customer_fk(primary_key=True)
    record_id: Mapped[str] = mapped_column(String(100), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[str] = mapped_column(String(20), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")   # last event sent (for revokes)
    version: Mapped[int] = mapped_column(BigInteger, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


OUTBOX_KINDS = ("delta", "revoke", "digest", "snapshot", "marker")
OUTBOX_STATUS = ("pending", "sent", "dropped")


class Outbox(Base):
    """Events waiting for (or done with) delivery. Delivered strictly in id order per customer; doubles as the
    delivery log (SIEM event id, attempts, last error)."""
    __tablename__ = "outbox"
    __table_args__ = (
        CheckConstraint(f"kind IN {OUTBOX_KINDS}", name="kind_valid"),
        CheckConstraint(f"status IN {OUTBOX_STATUS}", name="status_valid"),
    )

    id: Mapped[int] = mapped_column(BigInteger, IdentityColumn(always=False), primary_key=True)
    customer_id: Mapped[uuid.UUID] = _customer_fk()
    record_id: Mapped[str] = mapped_column(String(100), nullable=False)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    snapshot_id: Mapped[str | None] = mapped_column(String(64), index=True)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(String(10), nullable=False, server_default="pending", index=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                      nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text)
    event_id: Mapped[str | None] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SnapshotRun(Base):
    """One full send of a customer's context, and its read-back verification."""
    __tablename__ = "snapshot_run"
    __table_args__ = (
        CheckConstraint("verify_status IS NULL OR verify_status IN ('ok', 'missing', 'error')",
                        name="verify_status_valid"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    customer_id: Mapped[uuid.UUID] = _customer_fk()
    trigger: Mapped[str] = mapped_column(String(20), nullable=False)          # schedule | manual | first
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    total: Mapped[int] = mapped_column(Integer, nullable=False)                # events incl. digest and marker
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_count: Mapped[int | None] = mapped_column(Integer)
    verify_status: Mapped[str | None] = mapped_column(String(10))
    verify_detail: Mapped[str | None] = mapped_column(Text)


PUBLISH_TABLES = ("customer_destination", "published_record", "outbox", "snapshot_run")
