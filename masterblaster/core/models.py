"""Core spine: tenancy, partners, users, the shared entity model, and the audit log.

Row-level security (see core.db and migration 0002):
* ``customer`` rows are visible when ``mb_customer_allowed(id)``.
* every entity table and ``audit_log`` carries ``customer_id`` and is visible when ``mb_customer_allowed(customer_id)``
  (audit rows without a customer only to all-customer sessions).
* ``tenant``, ``partner`` and ``app_user`` are not row-secured: they are only reachable through admin code paths and
  authentication; tenant credentials are encrypted at rest.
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
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy import Identity as IdentityColumn  # not to be confused with the Identity entity below
from sqlalchemy.dialects.postgresql import CIDR, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base

SOC_ROLES = ("viewer", "editor", "admin")
PARTNER_ROLES = ("partner_viewer", "partner_editor", "partner_admin")
ENTITY_TYPES = ("host", "identity", "application")
ALIAS_TYPES = (
    "hostname", "fqdn", "ip", "sensor_id",                        # hosts (sensor_id: the EDR agent id)
    "upn", "email", "sam", "domain_sam", "sid", "object_id",     # identities
    "process_name", "app_name", "path", "hash",                  # applications
)
ADDRESS_KINDS = ("egress", "vpn", "office", "scanner", "other")


def _uuid() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid())


def _created() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


def _customer_fk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), ForeignKey("customer.id", ondelete="CASCADE"), nullable=False, index=True)


# --- tenancy


class Tenant(Base):
    """One tenant (a Sekoia workspace, an Elastic deployment, ...)."""
    __tablename__ = "tenant"

    id: Mapped[uuid.UUID] = _uuid()
    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False)
    siem_type: Mapped[str] = mapped_column(String(50), nullable=False)
    settings: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")   # non-secret settings
    secrets_encrypted: Mapped[str | None] = mapped_column(Text)                          # SecretBox(JSON of secrets)
    allow_writes: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    send_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")   # master send switch
    created_at: Mapped[datetime] = _created()

    customers: Mapped[list[Customer]] = relationship(back_populates="tenant")


class Partner(Base):
    """An MSP partner organisation; its users curate the customers assigned to it."""
    __tablename__ = "partner"

    id: Mapped[uuid.UUID] = _uuid()
    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False)
    created_at: Mapped[datetime] = _created()


class Customer(Base):
    """One customer partition inside a tenant (Sekoia community, Elastic space or customer data stream)."""
    __tablename__ = "customer"
    __table_args__ = (UniqueConstraint("tenant_id", "external_id", name="uq_customer_tenant_external"),)

    id: Mapped[uuid.UUID] = _uuid()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenant.id", ondelete="CASCADE"),
                                                 nullable=False, index=True)
    external_id: Mapped[str] = mapped_column(String(200), nullable=False)
    name: Mapped[str] = mapped_column(String(300), nullable=False)
    parent_external_id: Mapped[str | None] = mapped_column(String(200))
    partner_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True),
                                                         ForeignKey("partner.id", ondelete="SET NULL"), index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    collect_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")  # telemetry reads
    attributes: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    created_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    tenant: Mapped[Tenant] = relationship(back_populates="customers")


# --- users


class AppUser(Base):
    """A person who signs in. SOC users have ``soc_role``; partner users have ``partner_id`` + ``partner_role``."""
    __tablename__ = "app_user"
    __table_args__ = (
        CheckConstraint(
            "(soc_role IS NOT NULL AND partner_id IS NULL AND partner_role IS NULL) OR "
            "(soc_role IS NULL AND partner_id IS NOT NULL AND partner_role IS NOT NULL)",
            name="soc_xor_partner"),
        CheckConstraint(f"soc_role IS NULL OR soc_role IN {SOC_ROLES}", name="soc_role_valid"),
        CheckConstraint(f"partner_role IS NULL OR partner_role IN {PARTNER_ROLES}", name="partner_role_valid"),
        Index("uq_app_user_email_lower", text("lower(email)"), unique=True),
    )

    id: Mapped[uuid.UUID] = _uuid()
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(200))
    password_hash: Mapped[str | None] = mapped_column(String(300))
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    soc_role: Mapped[str | None] = mapped_column(String(32))
    partner_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True),
                                                         ForeignKey("partner.id", ondelete="CASCADE"), index=True)
    partner_role: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = _created()


# --- entities (all scoped, all row-secured)


class Person(Base):
    """One human, linking the identities they use (MasterBlaster's person layer)."""
    __tablename__ = "person"

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer_fk()
    display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    created_at: Mapped[datetime] = _created()


class Host(Base):
    __tablename__ = "host"
    __table_args__ = (UniqueConstraint("customer_id", "canonical_name", name="uq_host_customer_name"),)

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer_fk()
    canonical_name: Mapped[str] = mapped_column(String(300), nullable=False)   # normalised, lowercase
    display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    created_at: Mapped[datetime] = _created()


class Identity(Base):
    __tablename__ = "identity"
    __table_args__ = (UniqueConstraint("customer_id", "canonical_id", name="uq_identity_customer_canonical"),)

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer_fk()
    canonical_id: Mapped[str] = mapped_column(String(320), nullable=False)     # normalised, lowercase
    display_name: Mapped[str] = mapped_column(String(320), nullable=False)
    person_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True),
                                                        ForeignKey("person.id", ondelete="SET NULL"), index=True)
    created_at: Mapped[datetime] = _created()


class Application(Base):
    __tablename__ = "application"
    __table_args__ = (UniqueConstraint("customer_id", "canonical_name", name="uq_application_customer_name"),)

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer_fk()
    canonical_name: Mapped[str] = mapped_column(String(300), nullable=False)
    display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    created_at: Mapped[datetime] = _created()


class Alias(Base):
    """Every form an entity can appear as in telemetry. One alias value maps to one entity per customer."""
    __tablename__ = "alias"
    __table_args__ = (
        UniqueConstraint("customer_id", "alias_type", "value_norm", name="uq_alias_customer_type_value"),
        CheckConstraint(f"entity_type IN {ENTITY_TYPES}", name="entity_type_valid"),
        CheckConstraint(f"alias_type IN {ALIAS_TYPES}", name="alias_type_valid"),
        Index("ix_alias_entity", "entity_type", "entity_id"),
        Index("ix_alias_value_trgm", "value_norm", postgresql_using="gin",
              postgresql_ops={"value_norm": "gin_trgm_ops"}),
    )

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer_fk()
    entity_type: Mapped[str] = mapped_column(String(20), nullable=False)
    entity_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    alias_type: Mapped[str] = mapped_column(String(20), nullable=False)
    value_norm: Mapped[str] = mapped_column(String(400), nullable=False)
    value_raw: Mapped[str] = mapped_column(String(400), nullable=False)
    created_at: Mapped[datetime] = _created()


class KnownAddress(Base):
    """An address range known for a customer (egress IP, VPN range, office, scanner...)."""
    __tablename__ = "known_address"
    __table_args__ = (
        UniqueConstraint("customer_id", "cidr", name="uq_known_address_customer_cidr"),
        CheckConstraint(f"kind IN {ADDRESS_KINDS}", name="kind_valid"),
    )

    id: Mapped[uuid.UUID] = _uuid()
    customer_id: Mapped[uuid.UUID] = _customer_fk()
    cidr: Mapped[str] = mapped_column(CIDR, nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    label: Mapped[str | None] = mapped_column(String(300))
    created_at: Mapped[datetime] = _created()


# --- audit


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, IdentityColumn(always=False), primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    customer_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("customer.id",
                                                                                         ondelete="CASCADE"),
                                                       index=True)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    actor_label: Mapped[str] = mapped_column(String(320), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_id: Mapped[str | None] = mapped_column(String(64))
    before: Mapped[dict | None] = mapped_column(JSONB)
    after: Mapped[dict | None] = mapped_column(JSONB)


CUSTOMERD_TABLES = ("person", "host", "identity", "application", "alias", "known_address")


class ApiToken(Base):
    """Bearer tokens for the REST API. Stored as SHA-256 hashes; act as their user, with the user's access."""
    __tablename__ = "api_token"

    id: Mapped[uuid.UUID] = _uuid()
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("app_user.id", ondelete="CASCADE"),
                                               nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = _created()
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
