"""Connector interfaces and the SIEM-neutral data types they exchange.

A connector implements whichever interfaces its SIEM supports and declares them in ``capabilities()``. The core only
calls an interface after checking the capability, so unsupported features degrade gracefully.

Gated writes (provisioning, agent guidance, detection rules) must refuse with ``ProvisioningDisabled`` unless the
tenant's ``allow_writes`` setting is on.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable


class Capability(StrEnum):
    DIRECTORY = "directory"                         # list customers
    TELEMETRY = "telemetry"                         # read canonical telemetry
    PUBLISH = "publish"                             # push context events
    PROVISION = "provision"                         # create the destination (gated)
    VERIFY = "verify"                               # read-back count
    AGENT_GUIDANCE_RENDER = "agent_guidance:render"
    AGENT_GUIDANCE_APPLY = "agent_guidance:apply"   # gated
    NATIVE_CRITICALITY = "native_criticality"
    DETECTION_RULES_RENDER = "detection_rules:render"
    DETECTION_RULES_APPLY = "detection_rules:apply"  # gated
    RUNBOOKS = "runbooks"                           # per-rule runbooks (read; apply gated)
    ALERTS = "alerts"                               # read the SIEM's alerts and the entities in them


class ProvisioningDisabled(RuntimeError):
    """A gated write was attempted while the tenant does not allow writes."""


class CanonicalStream(StrEnum):
    AUTHENTICATION = "authentication"
    PROCESS_START = "process_start"
    NETWORK_CONNECTION = "network_connection"
    SIGN_IN = "sign_in"
    DIRECTORY_CHANGE = "directory_change"


@dataclass(frozen=True)
class Customer:
    """One customer partition inside a SIEM tenant (Sekoia community, Elastic space or customer data stream)."""
    external_id: str                  # the SIEM's own id (community uuid, space id, ...)
    name: str
    parent_external_id: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Cursor:
    """Opaque to the core; only the connector that produced it understands it."""
    value: str


@dataclass
class Page:
    items: list[dict[str, Any]]       # canonical telemetry records (docs/TELEMETRY.md)
    next_cursor: Cursor | None
    exhausted: bool


@dataclass(frozen=True)
class DeliveryId:
    value: str


@dataclass
class ProvisioningPlan:
    customer: Customer
    exists: dict[str, str]            # artefact -> SIEM id, for what already exists
    to_create: list[str]              # artefacts that would be created
    notes: list[str] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return not self.to_create


@dataclass(frozen=True)
class Destination:
    """Where a customer's context goes. ``secret`` is stored encrypted by the core, never logged."""
    customer: Customer
    reference: dict[str, str]         # SIEM ids (format/intake/index template/data stream, ...)
    secret: str | None = None


@dataclass(frozen=True)
class SettingField:
    name: str
    label: str
    kind: str = "text"                # text | secret | url | select | bool
    required: bool = True
    options: tuple[str, ...] = ()
    help: str = ""
    advanced: bool = False            # hidden under "Advanced" in the UI: sensible defaults are derived


@runtime_checkable
class Connector(Protocol):
    """Every connector provides identity, capabilities and its settings form. Interfaces below are optional."""
    siem_type: str

    def capabilities(self) -> set[Capability]: ...
    @classmethod
    def settings_schema(cls) -> list[SettingField]: ...


class TenantDirectory(Protocol):
    def list_customers(self) -> list[Customer]: ...


class TelemetrySource(Protocol):
    def fetch(self, customer: Customer, stream: CanonicalStream, cursor: Cursor | None, until: datetime,
              limit: int = 1000) -> Page: ...


class ContextPublisher(Protocol):
    def publish(self, customer: Customer, destination: Destination, events: list[dict[str,
                                                                                      Any]]) -> list[DeliveryId]: ...


class DestinationProvisioner(Protocol):
    def plan(self, customer: Customer) -> ProvisioningPlan: ...
    def apply(self, customer: Customer, plan: ProvisioningPlan) -> Destination: ...


class DeliveryVerifier(Protocol):
    def count(self, customer: Customer, snapshot_id: str, since: datetime) -> int: ...


class AgentGuidance(Protocol):
    def render_guidance(self, customer: Customer, guidance_markdown: str) -> str: ...
    def apply_guidance(self, customer: Customer, rendered: str) -> None: ...          # gated


class NativeEnrichment(Protocol):
    def push_criticality(self, customer: Customer, items: list[dict[str, str]]) -> None: ...   # gated


class AlertSource(Protocol):
    """READ ONLY. ``list_alerts``: recent alerts of a customer, newest first, as dicts with id, short_id, title, rule,
    urgency (0-100), urgency_label, status, created_at (ISO). ``alert_subjects``: one alert plus what its events name:
    hosts, accounts, processes, command_lines, ips (lists of strings), first_seen / created_at (ISO)."""
    def list_alerts(self, customer: Customer, days: int = 7, limit: int = 100) -> list[dict[str, Any]]: ...
    def alert_subjects(self, customer: Customer, alert_id: str) -> dict[str, Any]: ...
    # collection (context loop): alerts created / updated in a window, and one asset an alert names, as CANONICAL
    # records (schema alert.yml: ``alert`` / ``alert_asset``, internal keys), built through the alert mapping
    # (masterblaster/normalization/sources/siem_alerts.yml, one block per SIEM: ``mapping.api_records``)
    def alerts_changed(self, customer: Customer, start: datetime, end: datetime) -> list[dict[str, Any]]: ...
    def asset(self, customer: Customer, asset_id: str) -> dict[str, Any]: ...


class DetectionContent(Protocol):
    def render_rules(self, rules: list[dict[str, Any]]) -> list[dict[str, Any]]: ...
    def apply_rules(self, customer: Customer, artifacts: list[dict[str, Any]]) -> None: ...   # gated
