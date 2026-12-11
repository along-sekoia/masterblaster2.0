"""Machine Derived fact tables (migration 0005): MasterBlaster 1.x's fact store on the 2.0 spine.

Same facts, same upsert keys and semantics as 1.x (db/migrations/001_init.sql @ 568a6d1): first_seen is never
updated, last_seen = GREATEST, counters add, logon types OR together. Differences: every row carries its customer (row-
level security), and hosts / identities are the shared entities (``host.id`` / ``identity.id``) resolved through the
alias table, instead of 1.x's text ids. The raw account string is kept for display. 1.x's ``user_host_seen`` mirror
table is an index here (``ix_host_user_seen_identity``): Postgres serves both directions from one table.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from masterblaster.core.db import Base


def _customer() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"), nullable=False, index=True)


def _host(primary_key: bool = True) -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), ForeignKey("host.id", ondelete="CASCADE"), primary_key=primary_key)


def _identity(primary_key: bool = True) -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), ForeignKey("identity.id", ondelete="CASCADE"), primary_key=primary_key)


def _ts() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), nullable=False)


def _count() -> Mapped[int]:
    return mapped_column(BigInteger, nullable=False, server_default="0")


class HostFact(Base):
    """1.x host_profile: derived role, exposure, importance components, prose."""
    __tablename__ = "host_fact"
    __table_args__ = (CheckConstraint("exposure IN ('unknown', 'internal', 'public')", name="exposure_valid"),)

    host_id: Mapped[uuid.UUID] = _host()
    customer_id: Mapped[uuid.UUID] = _customer()
    os: Mapped[str | None] = mapped_column(String(200))
    derived_role: Mapped[str | None] = mapped_column(String(40))
    exposure: Mapped[str] = mapped_column(String(10), nullable=False, server_default="unknown")
    user_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    observed_app_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    importance_components: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    summary: Mapped[str | None] = mapped_column(Text)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_updated: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class IdentityFact(Base):
    """1.x identity_profile. (The last-sign-in snapshot, identity_last_signin in 1.x, was dropped 2026-11-22.)"""
    __tablename__ = "identity_fact"

    identity_id: Mapped[uuid.UUID] = _identity()
    customer_id: Mapped[uuid.UUID] = _customer()
    upn: Mapped[str | None] = mapped_column(String(320))
    privileged: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    pim_eligible: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    owns_app_reg: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    summary: Mapped[str | None] = mapped_column(Text)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_updated: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class HostUserSeen(Base):
    """Observed access: which identity authenticated to which host (1.x host_user_seen + user_host_seen)."""
    __tablename__ = "host_user_seen"
    __table_args__ = (
        CheckConstraint("fidelity IN ('full', 'partial')", name="fidelity_valid"),
        Index("ix_host_user_seen_identity", "identity_id", "last_seen"),
    )

    host_id: Mapped[uuid.UUID] = _host()
    identity_id: Mapped[uuid.UUID] = _identity()
    customer_id: Mapped[uuid.UUID] = _customer()
    account: Mapped[str] = mapped_column(String(320), nullable=False)       # as the telemetry spelled it
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()
    logon_types: Mapped[int] = _count()                                     # bitmask, 1 << LogonType
    event_count: Mapped[int] = _count()
    fidelity: Mapped[str] = mapped_column(String(10), nullable=False, server_default="full")


class HostAuthEdge(Base):
    """Direction: identity authenticated to ``dest_host_id`` FROM ``source_host_id``."""
    __tablename__ = "host_auth_edge"
    __table_args__ = (Index("ix_host_auth_edge_source", "source_host_id"),)

    dest_host_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("host.id", ondelete="CASCADE"),
                                                    primary_key=True)
    identity_id: Mapped[uuid.UUID] = _identity()
    source_host_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("host.id", ondelete="CASCADE"),
                                                      primary_key=True)
    customer_id: Mapped[uuid.UUID] = _customer()
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()
    count: Mapped[int] = _count()


class HostListener(Base):
    __tablename__ = "host_listener"

    host_id: Mapped[uuid.UUID] = _host()
    bind_addr: Mapped[str] = mapped_column(String(100), primary_key=True)
    port: Mapped[int] = mapped_column(Integer, primary_key=True)
    process: Mapped[str] = mapped_column(String(300), primary_key=True)
    customer_id: Mapped[uuid.UUID] = _customer()
    external_peer_seen: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()


class HostProcessSeen(Base):
    __tablename__ = "host_process_seen"
    __table_args__ = (CheckConstraint("fidelity IN ('full', 'partial')", name="fidelity_valid"),)

    host_id: Mapped[uuid.UUID] = _host()
    normalized_path: Mapped[str] = mapped_column(String(1000), primary_key=True)
    parent_path: Mapped[str] = mapped_column(String(1000), primary_key=True, server_default="")
    customer_id: Mapped[uuid.UUID] = _customer()
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()
    exec_count: Mapped[int] = _count()
    fidelity: Mapped[str] = mapped_column(String(10), nullable=False, server_default="full")


class _IdentitySeen:
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()
    count: Mapped[int] = _count()


class IdentityPlatformSeen(_IdentitySeen, Base):
    __tablename__ = "identity_platform_seen"
    identity_id: Mapped[uuid.UUID] = _identity()
    platform: Mapped[str] = mapped_column(String(100), primary_key=True)
    customer_id: Mapped[uuid.UUID] = _customer()


class IdentityAsnSeen(_IdentitySeen, Base):
    __tablename__ = "identity_asn_seen"
    identity_id: Mapped[uuid.UUID] = _identity()
    asn: Mapped[str] = mapped_column(String(100), primary_key=True)
    customer_id: Mapped[uuid.UUID] = _customer()
    asn_type: Mapped[str | None] = mapped_column(String(50))
    country: Mapped[str | None] = mapped_column(String(10))


class IdentityUaSeen(_IdentitySeen, Base):
    __tablename__ = "identity_ua_seen"
    identity_id: Mapped[uuid.UUID] = _identity()
    ua_family: Mapped[str] = mapped_column(String(50), primary_key=True)
    ua_major: Mapped[str] = mapped_column(String(20), primary_key=True, server_default="")
    customer_id: Mapped[uuid.UUID] = _customer()
    raw_example: Mapped[str | None] = mapped_column(Text)


class IdentityAppSeen(_IdentitySeen, Base):
    __tablename__ = "identity_app_seen"
    identity_id: Mapped[uuid.UUID] = _identity()
    app_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    customer_id: Mapped[uuid.UUID] = _customer()
    app_name: Mapped[str | None] = mapped_column(String(300))


class IdentityDeviceSeen(_IdentitySeen, Base):
    __tablename__ = "identity_device_seen"
    identity_id: Mapped[uuid.UUID] = _identity()
    device_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    customer_id: Mapped[uuid.UUID] = _customer()


class IdentityAuthMethod(Base):
    __tablename__ = "identity_authmethod"
    __table_args__ = (CheckConstraint("strength IN ('phishing_resistant', 'adequate', 'weak')",
                                      name="strength_valid"),)

    identity_id: Mapped[uuid.UUID] = _identity()
    method: Mapped[str] = mapped_column(String(100), primary_key=True)
    customer_id: Mapped[uuid.UUID] = _customer()
    strength: Mapped[str] = mapped_column(String(20), nullable=False)
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()


class IdentityRisk(Base):
    """2.0: identity-protection risk detections per identity and risk type (Entra ID Protection, migration 0008).
    Counters add; level / state / detail / last IP and country follow the newest detection."""
    __tablename__ = "identity_risk"

    identity_id: Mapped[uuid.UUID] = _identity()
    risk_type: Mapped[str] = mapped_column(String(100), primary_key=True)
    customer_id: Mapped[uuid.UUID] = _customer()
    level: Mapped[str | None] = mapped_column(String(20))
    state: Mapped[str | None] = mapped_column(String(40))
    detail: Mapped[str | None] = mapped_column(String(200))
    timing: Mapped[str | None] = mapped_column(String(20))
    last_ip: Mapped[str | None] = mapped_column(String(64))
    last_country: Mapped[str | None] = mapped_column(String(64))
    count: Mapped[int] = _count()
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()


class IdentityGroupChange(Base):
    """2.0: group membership changes per identity and group, from directory audit logs (migration 0009). Counters add;
    the last change and its actor follow the newest event. BloodHound's membership snapshot stays the posture source
    of truth; this is the real-time trail of who was added or removed, and by whom."""
    __tablename__ = "identity_group_change"

    identity_id: Mapped[uuid.UUID] = _identity()
    group_key: Mapped[str] = mapped_column(String(300), primary_key=True)     # group id, else its name
    customer_id: Mapped[uuid.UUID] = _customer()
    group_id: Mapped[str | None] = mapped_column(String(200))
    group_name: Mapped[str | None] = mapped_column(String(300))
    last_change: Mapped[str] = mapped_column(String(10), nullable=False)
    last_actor: Mapped[str | None] = mapped_column(String(320))
    added: Mapped[int] = _count()
    removed: Mapped[int] = _count()
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()


class IdentityAccountChange(Base):
    """2.0: account changes per identity and kind of change (created, updated, password_changed, ...), from directory
    audit logs (migration 0010). ``properties``: every property name seen changed (values are not kept);
    ``account_enabled``: the newest reported enabled state."""
    __tablename__ = "identity_account_change"

    identity_id: Mapped[uuid.UUID] = _identity()
    change: Mapped[str] = mapped_column(String(20), primary_key=True)
    customer_id: Mapped[uuid.UUID] = _customer()
    properties: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    account_enabled: Mapped[bool | None] = mapped_column(Boolean)
    last_actor: Mapped[str | None] = mapped_column(String(320))
    count: Mapped[int] = _count()
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()


class SiemAlert(Base):
    """2.0: the SIEM's alerts for a customer, read on the context loop (migration 0013). Status / urgency follow the
    SIEM (re-read whenever the alert is updated). Linked to hosts and identities through their assets. Rows are the
    canonical ``alert`` record (schema alert.yml); ``state`` (open / closed) is what MasterBlaster reads."""
    __tablename__ = "siem_alert"
    __table_args__ = (CheckConstraint("state IN ('open', 'closed')", name="state_valid"),)

    customer_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"),
                                                primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    short_id: Mapped[str | None] = mapped_column(String(64))
    title: Mapped[str | None] = mapped_column(String(500))
    rule: Mapped[str | None] = mapped_column(String(300))
    urgency: Mapped[int | None] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(10), nullable=False, server_default="open")   # canonical (0015)
    status: Mapped[str | None] = mapped_column(String(40))                                  # the SIEM's label
    created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SiemAlertAsset(Base):
    """2.0: a SIEM asset an alert involves, resolved once to a MasterBlaster host or identity (null when unknown)."""
    __tablename__ = "siem_alert_asset"

    customer_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"),
                                                primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str | None] = mapped_column(String(400))
    asset_type: Mapped[str | None] = mapped_column(String(40))
    entity_type: Mapped[str | None] = mapped_column(String(20))
    entity_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), index=True)
    resolved_at: Mapped[datetime] = _ts()


class SiemAlertLink(Base):
    """2.0: alert -> asset (an alert names several; an asset appears in many)."""
    __tablename__ = "siem_alert_link"

    customer_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"),
                                                primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)


class OAuthGrant(Base):
    __tablename__ = "oauth_grant"

    customer_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"),
                                                primary_key=True)
    app_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    sp_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    scopes: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    consent_type: Mapped[str | None] = mapped_column(String(50))
    granted_by: Mapped[str | None] = mapped_column(String(320))
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()


class TelemetryWatermark(Base):
    """Where collection resumes, per customer and canonical stream (cursor is opaque, connector-owned)."""
    __tablename__ = "telemetry_watermark"

    customer_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"),
                                                primary_key=True)
    stream: Mapped[str] = mapped_column(String(40), primary_key=True)
    cursor: Mapped[str | None] = mapped_column(Text)
    last_run: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    last_error: Mapped[str | None] = mapped_column(Text)        # a failure: the stream retries sooner
    last_note: Mapped[str | None] = mapped_column(Text)         # e.g. an incomplete window: recorded, not retried


MACHINE_TABLES = ("host_fact", "identity_fact", "host_user_seen", "host_auth_edge", "host_listener",
                  "host_process_seen", "identity_platform_seen", "identity_asn_seen", "identity_ua_seen",
                  "identity_app_seen", "identity_device_seen", "identity_authmethod", "oauth_grant",
                  "telemetry_watermark", "identity_risk", "identity_group_change", "identity_account_change",
                  "siem_alert", "siem_alert_asset", "siem_alert_link")
