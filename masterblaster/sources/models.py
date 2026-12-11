"""Direct per-customer sources (BloodHound) and the posture store (migration 0006).

Posture is SNAPSHOT state, not accumulating counters: each pull states "this is how the directory looks now".
``posture_fact`` holds the current state (one row per fact ever seen, ``present`` = in the latest complete view);
``posture_change`` holds every difference between successive snapshots, judged against Business Context.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Index, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from masterblaster.core.db import Base

SOURCE_KINDS = ("bloodhound_ce",)
SEVERITIES = ("info", "low", "medium", "high", "critical")


def _customer() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"), nullable=False, index=True)


def _uuid() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())


class CustomerSource(Base):
    """One direct source for one customer. Credentials live in ``secrets_encrypted`` (SecretBox)."""
    __tablename__ = "customer_source"
    __table_args__ = (CheckConstraint("kind IN (" + ", ".join(f"'{k}'" for k in SOURCE_KINDS) + ")",
                                      name="kind_valid"),)

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer()
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    settings: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    secrets_encrypted: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    last_run: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    last_stats: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class PostureSnapshot(Base):
    """One pull. ``complete=False``: counts dropped sharply, so its removals are held back (guardrail)."""
    __tablename__ = "posture_snapshot"

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer()
    source_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("customer_source.id",
                                                                             ondelete="CASCADE"), nullable=False)
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    counts: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")     # facts per kind
    complete: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    baseline: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    changes: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    note: Mapped[str | None] = mapped_column(Text)


class PostureFact(Base):
    """Current directory state: ``kind`` relation from ``subject`` to ``object`` (names as the source spells them,
    lowercased keys), resolved onto MasterBlaster entities where they exist."""
    __tablename__ = "posture_fact"
    __table_args__ = (
        Index("uq_posture_fact_key", "source_id", "kind", "subject_key", "object_key", unique=True),
        Index("ix_posture_fact_subject_entity", "subject_entity_id"),
        Index("ix_posture_fact_object_entity", "object_entity_id"),
    )

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer()
    source_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("customer_source.id",
                                                                             ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    subject_key: Mapped[str] = mapped_column(String(400), nullable=False)
    object_key: Mapped[str] = mapped_column(String(400), nullable=False)
    subject: Mapped[str] = mapped_column(String(400), nullable=False)
    object: Mapped[str] = mapped_column(String(400), nullable=False)
    subject_type: Mapped[str | None] = mapped_column(String(20))       # host | identity | group | other
    object_type: Mapped[str | None] = mapped_column(String(20))
    subject_entity_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    object_entity_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    attrs: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    present: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PostureChange(Base):
    """A difference between two snapshots, judged against Business Context. Published once."""
    __tablename__ = "posture_change"
    __table_args__ = (CheckConstraint(f"severity_hint IN {SEVERITIES}", name="severity_valid"),)

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer()
    # null for changes read from the SIEM's audit logs (origin "audit_log"); a BloodHound snapshot diff has both
    source_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("customer_source.id",
                                                                                    ondelete="CASCADE"))
    snapshot_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("posture_snapshot.id",
                                                                                      ondelete="CASCADE"))
    origin: Mapped[str] = mapped_column(String(20), nullable=False, server_default="snapshot")
    kind: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    subject: Mapped[str] = mapped_column(String(400), nullable=False)
    object: Mapped[str] = mapped_column(String(400), nullable=False)
    subject_entity_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    object_entity_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    before: Mapped[dict | None] = mapped_column(JSONB)
    after: Mapped[dict | None] = mapped_column(JSONB)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    expected: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    expected_reason: Mapped[str | None] = mapped_column(Text)
    impact: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    severity_hint: Mapped[str] = mapped_column(String(10), nullable=False)
    guidance: Mapped[str] = mapped_column(Text, nullable=False)
    # sent to the SIEM (where rules turn it into alerts)? False: kept in MasterBlaster only, e.g. an ordinary group
    # change while the source alerts on administrative (privileged) membership changes only
    publish: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")


SOURCE_TABLES = ("customer_source", "posture_snapshot", "posture_fact", "posture_change")
