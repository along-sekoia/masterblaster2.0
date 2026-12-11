"""In-memory connector implementing every interface. Used by unit tests and the contract suite's self-check."""
from __future__ import annotations

import itertools
import json
from datetime import datetime
from typing import Any

from ..base import (
    CanonicalStream,
    Capability,
    Cursor,
    Customer,
    DeliveryId,
    Destination,
    Page,
    ProvisioningDisabled,
    ProvisioningPlan,
    SettingField,
)


class FakeConnector:
    siem_type = "fake"

    def __init__(self, settings: dict[str, Any] | None = None, *, allow_writes: bool = False):
        self.settings = settings or {}
        self.allow_writes = allow_writes
        raw = self.settings.get("customers", ["a", "b"])
        ids = [s.strip() for s in raw.split(",") if s.strip()] if isinstance(raw, str) else list(raw)
        self.customers = [Customer(external_id=s, name=f"Customer {s}") for s in ids]
        self.telemetry: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self.destinations: dict[str, Destination] = {}
        self.delivered: dict[str, list[dict[str, Any]]] = {}
        self.rules: dict[str, list[dict[str, Any]]] = {}
        self.alerts: dict[str, list[dict[str, Any]]] = {}       # customer -> alert_subjects-shaped dicts (tests)
        self._ids = itertools.count(1)

    # identity -------------------------------------------------------------------------------------------
    def capabilities(self) -> set[Capability]:
        return set(Capability)

    @classmethod
    def settings_schema(cls) -> list[SettingField]:
        return [
            SettingField("customers", "Customer ids (comma separated)", required=False),
            SettingField("region", "Region", kind="select", required=False, options=("eu", "us")),
            SettingField("api_key", "API key", kind="secret", required=False),
        ]

    def _require_writes(self, what: str) -> None:
        if not self.allow_writes:
            raise ProvisioningDisabled(f"{what}: writes are disabled for this tenant")

    # directory ------------------------------------------------------------------------------------------
    def list_customers(self) -> list[Customer]:
        return list(self.customers)

    # telemetry ------------------------------------------------------------------------------------------
    def add_telemetry(self, customer: Customer, stream: CanonicalStream, events: list[dict[str, Any]]) -> None:
        self.telemetry.setdefault((customer.external_id, stream), []).extend(events)

    def fetch(self, customer: Customer, stream: CanonicalStream, cursor: Cursor | None, until: datetime,
              limit: int = 1000) -> Page:
        events = self.telemetry.get((customer.external_id, stream), [])
        start = int(cursor.value) if cursor else 0
        chunk = events[start:start + limit]
        end = start + len(chunk)
        return Page(items=chunk, next_cursor=Cursor(str(end)), exhausted=end >= len(events))

    # provisioning (gated) --------------------------------------------------------------------------------
    def plan(self, customer: Customer) -> ProvisioningPlan:
        if customer.external_id in self.destinations:
            return ProvisioningPlan(customer, exists=self.destinations[customer.external_id].reference, to_create=[])
        return ProvisioningPlan(customer, exists={}, to_create=["destination"])

    def apply(self, customer: Customer, plan: ProvisioningPlan) -> Destination:
        if plan.ready:
            return self.destinations[customer.external_id]
        self._require_writes("provision")
        dest = Destination(customer, reference={"destination": f"dest-{customer.external_id}"},
                           secret=f"key-{customer.external_id}")
        self.destinations[customer.external_id] = dest
        return dest

    # publish / verify -----------------------------------------------------------------------------------
    def publish(self, customer: Customer, destination: Destination, events: list[dict[str, Any]]) -> list[DeliveryId]:
        if destination.customer.external_id != customer.external_id:
            raise ValueError("destination belongs to another customer")
        self._require_writes("publish")
        stored = self.delivered.setdefault(customer.external_id, [])
        ids = []
        for ev in events:
            stored.append(json.loads(json.dumps(ev)))          # behave like a real SIEM: a copy, JSON-safe
            ids.append(DeliveryId(f"evt-{next(self._ids)}"))
        return ids

    def count(self, customer: Customer, snapshot_id: str, since: datetime) -> int:
        return sum(1 for ev in self.delivered.get(customer.external_id, [])
                   if ev.get("masterblaster", {}).get("context", {}).get("snapshot_id") == snapshot_id)

    # AI-agent guidance ---------------------------------------------------------------------------------------
    def render_guidance(self, customer: Customer, guidance_markdown: str) -> str:
        return guidance_markdown

    def apply_guidance(self, customer: Customer, rendered: str) -> None:
        self._require_writes("agent guidance")

    # detection rules ----------------------------------------------------------------------------------------
    def render_conditions(self, conditions: list[dict[str, Any]]) -> str:
        return " AND ".join(f"{c['field']}:{c.get('value', '*')}" for c in conditions)

    def render_rules(self, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{"name": r["name"], "severity": r.get("severity", "medium"),
                 "query": " AND ".join(f"{c['field']} {c.get('op', 'eq')} {c.get('value', '')}".strip()
                                       for c in r.get("conditions", [])) or r.get("query", "")} for r in rules]

    def apply_rules(self, customer: Customer, artifacts: list[dict[str, Any]]) -> list[str]:
        self._require_writes("detection rules")
        self.rules[customer.external_id if customer else "*"] = artifacts
        return [a["name"] for a in artifacts]

    # alerts (read) ----------------------------------------------------------------------------------------------
    def list_alerts(self, customer: Customer, days: int = 7, limit: int = 100) -> list[dict[str, Any]]:
        return list(self.alerts.get(customer.external_id, []))[:limit]

    def alert_subjects(self, customer: Customer, alert_id: str) -> dict[str, Any]:
        for a in self.alerts.get(customer.external_id, []):
            if alert_id in (a.get("id"), a.get("short_id")):
                return a
        raise LookupError("alert not found")

    def alerts_changed(self, customer: Customer, start, end) -> list[dict[str, Any]]:
        """The fake holds canonical ``alert`` records already (internal keys)."""
        def when(a):
            return a.get("updated_at") or a.get("created_at") or ""
        return [{"type": "alert", "state": "open", **a} for a in self.alerts.get(customer.external_id, [])
                if start.isoformat() <= when(a) < end.isoformat()]

    def asset(self, customer: Customer, asset_id: str) -> dict[str, Any]:
        found = self.assets.get(asset_id) if hasattr(self, "assets") else None    # tests set fake.assets
        if found is None:
            raise LookupError("asset not found")
        return {"type": "alert_asset", "id": asset_id, "ids": [], **found}

    # native enrichment ---------------------------------------------------------------------------------------
    def push_criticality(self, customer: Customer, items: list[dict[str, str]]) -> None:
        self._require_writes("native criticality")
