"""Business Context tables. All scoped and row-secured (migration 0003)."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from masterblaster.core.db import Base

from .vocabulary import APP_TRUST, ASSET_ROLES, CONTEXT_KINDS, CRITICALITY, IDENTITY_TYPES, RULE_TARGET, RULE_WHO


def _in(column: str, values: tuple[str, ...], nullable: bool = True) -> str:
    listed = ", ".join(f"'{v}'" for v in values)
    return f"{column} IS NULL OR {column} IN ({listed})" if nullable else f"{column} IN ({listed})"


def _uuid() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())


def _customer() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"), nullable=False, index=True)


def _ts() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class EntityLabel(Base):
    """Curated labels on one host, identity or application."""
    __tablename__ = "entity_label"
    __table_args__ = (
        UniqueConstraint("entity_type", "entity_id", name="uq_entity_label_entity"),
        CheckConstraint("entity_type IN ('host', 'identity', 'application')", name="entity_type_valid"),
        CheckConstraint(_in("criticality", CRITICALITY), name="criticality_valid"),
        CheckConstraint(_in("asset_role", ASSET_ROLES), name="asset_role_valid"),
        CheckConstraint(_in("identity_type", IDENTITY_TYPES), name="identity_type_valid"),
        CheckConstraint(_in("trust", APP_TRUST), name="trust_valid"),
    )

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer()
    entity_type: Mapped[str] = mapped_column(String(20), nullable=False)
    entity_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    criticality: Mapped[str | None] = mapped_column(String(20))
    asset_role: Mapped[str | None] = mapped_column(String(40))
    identity_type: Mapped[str | None] = mapped_column(String(40))
    trust: Mapped[str | None] = mapped_column(String(20))
    sensitivity: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    business_owner: Mapped[str | None] = mapped_column(String(200))
    technical_owner: Mapped[str | None] = mapped_column(String(200))
    department: Mapped[str | None] = mapped_column(String(200))
    notes: Mapped[str | None] = mapped_column(Text)
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = _ts()
    updated_by: Mapped[str | None] = mapped_column(String(320))


class AccessRule(Base):
    """Which access is expected: WHO may access WHAT (optionally HOW and WHEN), and WHY."""
    __tablename__ = "access_rule"
    __table_args__ = (
        CheckConstraint(_in("who_kind", RULE_WHO, nullable=False), name="who_kind_valid"),
        CheckConstraint(_in("target_kind", RULE_TARGET, nullable=False), name="target_kind_valid"),
        CheckConstraint("length(trim(reason)) > 0", name="reason_required"),
        CheckConstraint("valid_until IS NULL OR valid_from IS NULL OR valid_until > valid_from", name="window_valid"),
    )

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer()
    who_kind: Mapped[str] = mapped_column(String(20), nullable=False)
    who_value: Mapped[str] = mapped_column(String(320), nullable=False)
    target_kind: Mapped[str] = mapped_column(String(20), nullable=False)
    target_value: Mapped[str] = mapped_column(String(320), nullable=False)
    how: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    deleted: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    created_at: Mapped[datetime] = _ts()
    created_by: Mapped[str | None] = mapped_column(String(320))
    updated_at: Mapped[datetime] = _ts()
    updated_by: Mapped[str | None] = mapped_column(String(320))


class ContextItem(Base):
    """Time-bound context: maintenance windows, travel, changes, open cases, notes."""
    __tablename__ = "context_item"
    __table_args__ = (
        CheckConstraint(_in("kind", CONTEXT_KINDS, nullable=False), name="kind_valid"),
        UniqueConstraint("customer_id", "source_ref", name="uq_context_item_source"),
        CheckConstraint("valid_until IS NULL OR valid_from IS NULL OR valid_until > valid_from", name="window_valid"),
    )

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer()
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    body: Mapped[str | None] = mapped_column(Text)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    entities: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")    # [{"type", "id"}]
    countries: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")   # travel: ISO codes
    case_id: Mapped[str | None] = mapped_column(String(100))
    source_ref: Mapped[str | None] = mapped_column(String(100))     # imports: stable key per record (idempotent)
    closed: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    created_at: Mapped[datetime] = _ts()
    created_by: Mapped[str | None] = mapped_column(String(320))
    updated_at: Mapped[datetime] = _ts()
    updated_by: Mapped[str | None] = mapped_column(String(320))


class ChangeRequest(Base):
    """A partner change that needs SOC approval before it takes effect."""
    __tablename__ = "change_request"
    __table_args__ = (
        CheckConstraint("action IN ('set_labels', 'delete_rule')", name="action_valid"),
        CheckConstraint("status IN ('pending', 'approved', 'rejected', 'superseded')", name="status_valid"),
    )

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer()
    action: Mapped[str] = mapped_column(String(20), nullable=False)
    target_type: Mapped[str] = mapped_column(String(20), nullable=False)
    target_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    reason: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default="pending", index=True)
    requested_by: Mapped[str] = mapped_column(String(320), nullable=False)
    requested_at: Mapped[datetime] = _ts()
    decided_by: Mapped[str | None] = mapped_column(String(320))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str | None] = mapped_column(Text)


BUSINESS_TABLES = ("entity_label", "access_rule", "context_item", "change_request")
