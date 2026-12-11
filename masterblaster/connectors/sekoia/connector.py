"""Sekoia connector.

Reads (always allowed): communities and sub-communities, formats, intakes, entities, event search jobs (verification),
and the format *parse* endpoint (validates without storing).
Writes (gated by the tenant's ``allow_writes``; refused otherwise): creating/updating the MasterBlaster custom
format and its smart descriptions, creating the MasterBlaster intake, and publishing events to an intake.

Lessons from the live platform are encoded here: customers are sub-communities of a parent; formats live under
``/v1/ingest/formats/``; an intake needs an existing ``entity_uuid``; ``@timestamp`` must travel as ``timestamp``;
parser changes take minutes to reach ingestion (probe before a full push).
"""
from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from masterblaster.normalization import mapping as idmap
from masterblaster.scheduler import checkpoint
from masterblaster.schema.fields import load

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
from ..catalog import LogicalQuery, Summary
from . import schema, summaries, telemetry

REGIONS = {
    "FRA1": ("https://api.sekoia.io", "https://intake.sekoia.io"),
    "FRA2": ("https://app.fra2.sekoia.io/api", "https://intake.fra2.sekoia.io/api/v1/intake-http"),
    "MCO1": ("https://app.mco1.sekoia.io/api", "https://intake.mco1.sekoia.io/api/v1/intake-http"),
    "UAE1": ("https://app.uae1.sekoia.io/api", "https://intake.uae1.sekoia.io/api/v1/intake-http"),
    "USA1": ("https://app.usa1.sekoia.io/api", "https://intake.usa1.sekoia.io/api/v1/intake-http"),
    "SGP1": ("https://app.sgp1.sekoia.io/api", "https://intake.sgp1.sekoia.io/api/v1/intake-http"),
}
INTAKE_NAME = "MasterBlaster"
BATCH = 100


def derive_intake_url(api_url: str) -> str:
    """Intake host for an API endpoint not in REGIONS: https://app.<region>.sekoia.io/api -> intake.<region>...."""
    host = api_url.split("://", 1)[-1].split("/", 1)[0]
    if host.startswith("app."):
        return f"https://intake.{host[4:]}/api/v1/intake-http"
    return "https://intake.sekoia.io"


class SekoiaError(RuntimeError):
    pass


class ProvisioningError(RuntimeError):
    """Provisioning cannot proceed (e.g. the community has no entity to attach an intake to)."""


class SekoiaConnector:
    siem_type = "sekoia"

    def __init__(self, settings: dict[str, Any], *, allow_writes: bool = False,
                 transport: httpx.BaseTransport | None = None, poll_seconds: float = 2.0):
        api_url = (settings.get("api_url") or "").strip().rstrip("/")
        region = settings.get("region") or next((r for r, (api, _) in REGIONS.items() if api == api_url), None)
        if not api_url:
            region = region or "FRA1"
            if region not in REGIONS:
                raise ValueError(f"unknown Sekoia region {region!r}")
            api_url = REGIONS[region][0]
        self.region = region
        self.api_url = api_url
        self.intake_url = (settings.get("intake_url") or (REGIONS[region][1] if region in REGIONS
                                                            else derive_intake_url(api_url))).rstrip("/")
        self.parent_community = settings.get("parent_community") or None
        self.allow_writes = allow_writes
        self.poll_seconds = poll_seconds
        self.job_timeout = float(settings.get("search_timeout_seconds") or 180)
        self.backfill_days = float(settings.get("telemetry_backfill_days") or 7)
        # the context loop: each customer's streams and alerts are read every N hours (default 6, Settings); the raw
        # fallback paces its rounds the same way
        self.context_interval = timedelta(hours=float(settings.get("context_interval_hours") or 6))
        self.interval_minutes = self.context_interval.total_seconds() / 60
        # directory audit-log changes as posture changes (alerts): off | privileged | all (sources/audit_alerts.py)
        self.audit_change_alerts = str(settings.get("audit_change_alerts") or "off")
        self.max_job_events = min(int(settings.get("max_job_events") or 1000), 1000)   # platform paging limit
        key = settings.get("api_key") or ""
        self._api = httpx.Client(timeout=30, transport=transport,
                                 headers={"Authorization": f"Bearer {key}"} if key else {})
        self._intake = httpx.Client(timeout=30, transport=transport)

    # --- identity 
    def capabilities(self) -> set[Capability]:
        return {Capability.DIRECTORY, Capability.TELEMETRY, Capability.PUBLISH, Capability.PROVISION, Capability.VERIFY,
                Capability.DETECTION_RULES_RENDER, Capability.AGENT_GUIDANCE_RENDER,
                Capability.DETECTION_RULES_APPLY, Capability.RUNBOOKS, Capability.ALERTS}

    @classmethod
    def settings_schema(cls) -> list[SettingField]:
        return [
            SettingField("api_url", "API endpoint", kind="url", options=tuple(api for api, _ in REGIONS.values()),
                         help="Your Sekoia API base URL (pick your region)"),
            SettingField("api_key", "API key", kind="secret"),
            SettingField("parent_community", "Parent community UUID", required=False, advanced=True,
                         help="Found automatically: the community whose sub-communities are your customers"),
            SettingField("intake_url", "Intake URL", kind="url", required=False, advanced=True,
                         help="Derived from the API endpoint"),
            SettingField("region", "Region (legacy)", kind="select", options=tuple(REGIONS), required=False,
                         advanced=True),
            SettingField("telemetry_backfill_days", "Telemetry: days to read back on first collection (default 7)",
                         required=False, advanced=True),
            SettingField("context_interval_hours", "Context: hours between collections (default 6)",
                         required=False, help="How often each customer's telemetry and alerts are read to refresh "
                                              "its context"),
            SettingField("audit_change_alerts", "Alerts from directory audit-log changes", kind="select",
                         options=("off", "privileged", "all"), required=False, advanced=True,
                         help="off (default): stored and shown only. privileged: privileged group memberships, admin "
                              "consents, disabled / reset accounts that matter. all: every membership change too."),
        ]

    # --- HTTP helpers 
    RETRYABLE = frozenset({429, 500, 502, 503, 504})
    RETRIES = 4                      # attempts for reads: transient errors back off 2, 4, 8 s (Retry-After wins)
    retry_base = 2.0

    def _req(self, method: str, path: str, *, retry: bool | None = None, **kw) -> Any:
        """One API call. Reads (GET, and SOL query runs: ``retry=True``) retry transient failures (429, 5xx, network
        errors and timeouts) with back-off; platform writes retry a 429 once and nothing else (never blindly)."""
        retry = method == "GET" if retry is None else retry
        attempts = self.RETRIES if retry else 2
        for attempt in range(1, attempts + 1):
            try:
                resp = self._api.request(method, f"{self.api_url}{path}", **kw)
            except httpx.TransportError as exc:          # connect / read timeouts, resets
                if not retry or attempt == attempts:
                    raise SekoiaError(f"{method} {path} -> {type(exc).__name__}: {str(exc)[:200]}") from exc
                time.sleep(self.retry_base * 2 ** (attempt - 1))
                continue
            again = resp.status_code == 429 or (retry and resp.status_code in self.RETRYABLE)
            if again and attempt < attempts:
                wait = resp.headers.get("Retry-After")
                time.sleep(min(30, int(wait)) if wait and wait.isdigit() else self.retry_base * 2 ** (attempt - 1))
                continue
            break
        if resp.status_code >= 300:
            raise SekoiaError(f"{method} {path} -> HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.json() if resp.content else None

    def _read(self, path: str, **params) -> Any:
        return self._req("GET", path, params=params or None)

    def _write(self, method: str, path: str, what: str, **kw) -> Any:
        """Every platform-changing call goes through here."""
        if not self.allow_writes:
            raise ProvisioningDisabled(f"{what}: writes are disabled for this tenant")
        return self._req(method, path, **kw)

    def _paged(self, path: str, **params) -> list[dict]:
        out, offset = [], 0
        while True:
            page = self._read(path, limit=100, offset=offset, **params) or {}
            items = page.get("items", []) if isinstance(page, dict) else page
            out.extend(items)
            offset += len(items)
            total = page.get("total", offset) if isinstance(page, dict) else offset
            if not items or offset >= total:
                return out

    # --- TenantDirectory (read) 
    def list_customers(self) -> list[Customer]:
        """Customers. With a parent community: its sub-communities. Without: every community the key sees, where a
        community that has sub-communities is an MSSP parent (not a customer) and its sub-communities are."""
        if self.parent_community:
            try:
                parent = self._read(f"/v1/communities/{self.parent_community}") or {}
            except SekoiaError:                              # the name is a nicety: never block the directory
                parent = {}
            attrs = {"parent_name": parent.get("name")} if parent.get("name") else {}
            return [Customer(c["uuid"], c.get("name") or c["uuid"], parent_external_id=self.parent_community,
                          attributes=dict(attrs))
                    for c in self._paged(f"/v1/communities/{self.parent_community}/sub-communities")]
        communities = self._paged("/v1/communities")
        subs_of: dict[str, list[dict]] = {}
        known_subs: set[str] = set()
        for c in communities:
            if c["uuid"] in known_subs:
                continue                                   # a sub-community has no sub-communities of its own
            subs = self._paged(f"/v1/communities/{c['uuid']}/sub-communities")
            if subs:
                subs_of[c["uuid"]] = subs
                known_subs |= {x["uuid"] for x in subs}
        customers: dict[str, Customer] = {}
        names = {c["uuid"]: c.get("name") for c in communities}
        for parent, subs in subs_of.items():
            attrs = {"parent_name": names[parent]} if names.get(parent) else {}
            for x in subs:
                customers[x["uuid"]] = Customer(x["uuid"], x.get("name") or x["uuid"], parent_external_id=parent,
                                          attributes=dict(attrs))
        for c in communities:                              # stand-alone communities are customers themselves
            if c["uuid"] not in subs_of and c["uuid"] not in customers:
                customers[c["uuid"]] = Customer(c["uuid"], c.get("name") or c["uuid"])
        return list(customers.values())

    def parent_of_customers(self) -> str | None:
        """The MSSP parent community, if the key's customers all share one."""
        parents = {sc.parent_external_id for sc in self.list_customers()}
        return parents.pop() if len(parents) == 1 and None not in parents else None

    # --- DestinationProvisioner 
    def _find_format(self, community: str) -> dict | None:
        items = self._read("/v1/ingest/formats/", **{"match[community_uuid]": community,
                                                      "search": schema.FORMAT_NAME, "limit": 50}) or {}
        for f in items.get("items", []):
            if f.get("name") == schema.FORMAT_NAME and f.get("community_uuid") in (community, None):
                return f
        return None

    def _find_intake(self, community: str, format_uuid: str | None) -> dict | None:
        items = self._read("/v1/sic/conf/intakes", **{"match[community_uuid]": community,
                                                       "match[name]": INTAKE_NAME, "limit": 50}) or {}
        for i in items.get("items", []):
            if i.get("name") == INTAKE_NAME and (format_uuid is None or i.get("format_uuid") == format_uuid):
                return i
        return None

    def _find_entity(self, community: str) -> dict | None:
        items = self._read("/v1/sic/conf/entities", **{"match[community_uuid]": community, "limit": 50}) or {}
        found = items.get("items", [])
        return found[0] if found else None

    def schema_drift(self, format_uuid: str) -> list[str]:
        """Fields the deployed format is missing compared with fields.yml (read-only)."""
        deployed = self._read(f"/v1/ingest/formats/{format_uuid}/") or {}
        have = {t.get("name") for t in deployed.get("taxonomy") or []}
        return [n for n in load().names() if n not in have]

    def plan(self, customer: Customer) -> ProvisioningPlan:
        cu = customer.external_id
        exists, to_create, notes = {}, [], []
        fmt = self._find_format(cu)
        if fmt:
            exists["format"] = fmt["uuid"]
            missing = self.schema_drift(fmt["uuid"])
            if missing:
                to_create.append("format_update")
                notes.append(f"deployed format lacks {len(missing)} field(s) from fields.yml")
        else:
            to_create.append("format")
        intake = self._find_intake(cu, fmt["uuid"] if fmt else None)
        if intake:
            exists["intake"] = intake["uuid"]
        else:
            to_create.append("intake")
        entity = self._find_entity(cu)
        if entity:
            exists["entity"] = entity["uuid"]
        elif "intake" in to_create:
            notes.append("community has no entity; an intake cannot be created until one exists")
        return ProvisioningPlan(customer, exists=exists, to_create=to_create, notes=notes)

    def _intake_key(self, intake_uuid: str) -> str:
        return (self._read(f"/v1/sic/conf/intakes/{intake_uuid}") or {}).get("intake_key") or ""

    def apply(self, customer: Customer, plan: ProvisioningPlan) -> Destination:
        cu = customer.external_id
        ref = dict(plan.exists)
        if not plan.ready:
            if "intake" in plan.to_create and "entity" not in ref:
                raise ProvisioningError(f"community {cu} has no entity to attach the intake to")
            if "format" in plan.to_create:
                created = self._write("POST", "/v1/ingest/formats/", "create format", json=schema.format_body(cu))
                ref["format"] = created.get("uuid") or created.get("format_uuid")
                self._write("POST", f"/v1/ingest/formats/{ref['format']}/smart-descriptions",
                            "set smart descriptions", json={"content": schema.smart_descriptions()})
            if "format_update" in plan.to_create:
                body = schema.format_body()
                body.pop("community_uuid", None)
                self._write("PUT", f"/v1/ingest/formats/{ref['format']}/", "update format", json=body)
                self._write("POST", f"/v1/ingest/formats/{ref['format']}/smart-descriptions",
                            "set smart descriptions", json={"content": schema.smart_descriptions()})
            if "intake" in plan.to_create:
                intake = self._write("POST", "/v1/sic/conf/intakes", "create intake",
                                     json={"name": INTAKE_NAME, "community_uuid": cu,
                                           "entity_uuid": ref["entity"], "format_uuid": ref["format"]})
                ref["intake"] = intake["uuid"]
        reference = {k: ref[k] for k in ("format", "intake", "entity") if k in ref}
        return Destination(customer, reference=reference, secret=self._intake_key(reference["intake"]))

    # --- ContextPublisher (write: sends events) 
    def publish(self, customer: Customer, destination: Destination, events: list[dict[str, Any]]) -> list[DeliveryId]:
        if destination.customer.external_id != customer.external_id:
            raise ValueError("destination belongs to another customer")
        if not self.allow_writes:
            raise ProvisioningDisabled("publish: writes are disabled for this tenant")
        if not destination.secret:
            raise ProvisioningError("no intake key for this customer")
        ids: list[DeliveryId] = []
        for start in range(0, len(events), BATCH):
            batch = []
            for ev in events[start:start + BATCH]:
                doc = dict(ev)
                if "@timestamp" in doc:
                    doc.setdefault("timestamp", doc["@timestamp"])      # Sekoia parser cannot read '@timestamp'
                batch.append(json.dumps(doc, separators=(",", ":"), default=str))
            resp = self._intake.post(f"{self.intake_url}/jsons", json=batch,
                                     headers={"X-SEKOIAIO-INTAKE-KEY": destination.secret})
            if resp.status_code >= 300:
                raise SekoiaError(f"intake HTTP {resp.status_code}: {resp.text[:300]}")
            got = resp.json().get("event_ids") or []
            if len(got) != len(batch):
                raise SekoiaError(f"intake returned {len(got)} ids for {len(batch)} events")
            ids.extend(DeliveryId(i) for i in got)
        return ids

    # --- DeliveryVerifier (read) 
    def count(self, customer: Customer, snapshot_id: str, since: datetime, timeout: float = 120) -> int:
        now = datetime.now(UTC)
        job = self._req("POST", "/v1/sic/conf/events/search/jobs", json={
            "term": f'masterblaster.context.snapshot_id:"{snapshot_id}"',
            "earliest_time": since.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "latest_time": (now + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "community_uuids": [customer.external_id], "visible": False})
        deadline = time.monotonic() + timeout
        while True:
            info = self._read(f"/v1/sic/conf/events/search/jobs/{job['uuid']}") or {}
            if info.get("status") == 2:
                return int(info.get("total") or 0)
            if info.get("status") in (3, 4) or time.monotonic() > deadline:
                raise SekoiaError(f"search job {job['uuid']} did not complete (status {info.get('status')})")
            time.sleep(self.poll_seconds)

    # --- read-only validation of generated artefacts
    def parse_preview(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Run events through the generated parser via Sekoia's parse endpoint (nothing is stored)."""
        out = []
        for ev in events:
            doc = dict(ev)
            if "@timestamp" in doc:
                doc.setdefault("timestamp", doc["@timestamp"])
            res = self._req("POST", "/v1/ingest/formats/parse", json={
                "data": json.dumps(doc, default=str), "parser": schema.parser(), "taxonomy": schema.taxonomy()})
            out.append(res.get("output", {}))
        return out

    # --- rendering (no platform calls) 
    def render_rules(self, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Sekoia custom rules are Sigma (rules-catalog ``type: sigma``); the query form is for search / review."""
        return [{"name": r["name"], "description": r.get("description", ""), "severity": r.get("severity", "medium"),
                 "query": render_query(r["conditions"]), "sigma": render_sigma(r)} for r in rules]

    def apply_rules(self, customer: Customer | None, artifacts: list[dict[str, Any]],
                    alert_type_uuid: str | None = None) -> list[str]:
        """PLATFORM WRITE (gated): create or update custom Sigma rules in the rules catalog, for the parent
        community (customers are its sub-communities). Needs an alert type: the given one, else the first listed."""
        if not self.allow_writes:
            raise ProvisioningDisabled("detection rules: writes are disabled for this tenant")
        alert_type = alert_type_uuid or ((self._read("/v1/sic/conf/alerts/types", limit=1) or {}).get(
            "items") or [{}])[0].get("uuid")
        if not alert_type:
            raise SekoiaError("no alert type available for custom rules")
        existing = {r.get("name"): r.get("uuid") for r in self._paged("/v1/sic/conf/rules-catalog/rules")}
        done = []
        for a in artifacts:
            enabled = a.get("enabled", True)
            if not enabled and a["name"] not in existing:
                continue                                     # never create a rule only to switch it off
            body = {"name": a["name"], "type": "sigma", "description": a["description"], "payload": a["sigma"],
                    "severity": SIGMA_SEVERITY.get(a["severity"], 50), "effort": 2, "alert_type_uuid": alert_type,
                    "enabled": enabled, "tags": ["masterblaster"]}
            if self.parent_community:
                body["community_uuid"] = self.parent_community
            uid = existing.get(a["name"])
            if uid:
                self._write("PUT", f"/v1/sic/conf/rules-catalog/rules/{uid}", "update detection rule", json=body)
            else:
                self._write("POST", "/v1/sic/conf/rules-catalog/rules", "create detection rule", json=body)
            done.append(a["name"])
        return done

    def render_conditions(self, conditions: list[dict[str, Any]]) -> str:
        """SIEM-neutral conditions -> this SIEM's search syntax (used for agent guidance)."""
        return render_query(conditions)

    def render_guidance(self, customer: Customer, guidance_markdown: str) -> str:
        return guidance_markdown      # pasted into the agent's Instructions (no public API)

    def apply_guidance(self, customer: Customer | None, rendered: str) -> None:
        raise NotImplementedError("Roy's Instructions have no public API: paste the rendered text in Settings > "
                                  "AI agents > Alert/Case Investigation > Instructions (workspace or community)")

    # --- runbooks (Elevate: per-rule Legitimate scenarios / Investigation questions)
    # --- query catalog: native summaries through SOL (READ ONLY; connectors/sekoia/summaries.py) ------------------
    def summary_queries(self) -> set[LogicalQuery]:
        return set(summaries.SPECS)

    def summarize(self, customer: Customer, query: LogicalQuery, start: datetime, end: datetime) -> Summary:
        return summaries.summarize(self, customer, query, start, end)

    def summarize_many(self, customers: list[Customer], query: LogicalQuery, start: datetime,
                       end: datetime) -> dict[str, Summary]:
        """Several customers (communities) of this workspace at once: one SOL query per spec for all of them."""
        return summaries.summarize_many(self, customers, query, start, end)

    def query_stats(self) -> dict[str, int]:
        """What this connector asked SOL so far (runs, pages, rows, splits, ...): the collector's measurement."""
        return summaries.stats_of(self).snapshot()

    def cursor_time(self, cursor: Cursor) -> datetime | None:
        """Where this connector's raw cursor had got to (all its queries done up to then), for a switch to native."""
        try:
            since = [s for s in json.loads(cursor.value).get("since", []) if s]
        except (ValueError, AttributeError):
            return None
        return min(datetime.fromisoformat(s) for s in since) if since else None

    # --- AlertSource (READ ONLY: GET alerts; the events behind one alert via an invisible search job) ---------------
    @staticmethod
    def _when(value: Any) -> str | None:
        if value in (None, ""):
            return None
        if isinstance(value, int | float):
            return datetime.fromtimestamp(value, UTC).isoformat()
        return str(value)

    def _alert_out(self, a: dict[str, Any]) -> dict[str, Any]:
        urgency = a.get("urgency") or {}
        return {"id": a.get("uuid"), "short_id": a.get("short_id"), "title": a.get("title"),
                "rule": (a.get("rule") or {}).get("name"),
                "urgency": urgency.get("current_value", urgency.get("value")),
                "urgency_label": urgency.get("display"), "status": (a.get("status") or {}).get("name"),
                "created_at": self._when(a.get("created_at")), "first_seen": self._when(a.get("first_seen_at")),
                "source": a.get("source"), "target": a.get("target")}

    def list_alerts(self, customer: Customer, days: int = 7, limit: int = 100) -> list[dict[str, Any]]:
        now = datetime.now(UTC)
        window = f"{(now - timedelta(days=days)):%Y-%m-%dT%H:%M:%S.000Z},{now:%Y-%m-%dT%H:%M:%S.999Z}"
        page = self._read("/v1/sic/alerts", limit=min(limit, 100), **{
            "match[community_uuid]": customer.external_id, "date[created_at]": window}) or {}
        alerts = [self._alert_out(a) for a in (page.get("items", []) if isinstance(page, dict) else page)]
        return sorted(alerts, key=lambda a: a["created_at"] or "", reverse=True)

    def alerts_changed(self, customer: Customer, start: datetime, end: datetime) -> list[dict[str, Any]]:
        """Every alert of the customer created or updated in [start, end) (status changes included), as canonical
        ``alert`` records (schema alert.yml, mapping sources/siem_alerts.yml). Paged; one call per 100 alerts."""
        window = f"{start:%Y-%m-%dT%H:%M:%S.000Z},{end:%Y-%m-%dT%H:%M:%S.999Z}"
        out, offset = [], 0
        store = checkpoint.current()                  # resume: pages already read come from the checkpoint
        while True:
            key = checkpoint.key_of("alerts", customer.external_id, window, offset)
            page = store.get(key) if store else None
            if page is None:
                page = self._read("/v1/sic/alerts", limit=100, offset=offset, **{
                    "match[community_uuid]": customer.external_id, "date[updated_at]": window}) or {}
                if store:
                    store.put(key, page if isinstance(page, dict) else {"items": page})
            items = page.get("items", []) if isinstance(page, dict) else page
            out += [r for a in items for r in idmap.api_records("sekoia", "alert", a)]
            offset += len(items)
            if not items or offset >= int((page.get("total") if isinstance(page, dict) else 0) or 0):
                return out

    def asset(self, customer: Customer, asset_id: str) -> dict[str, Any]:
        """One Sekoia asset as a canonical ``alert_asset`` record (name, host / account, other identifiers such as
        EDR agent ids). READ ONLY."""
        a = self._read(f"/v2/asset-management/assets/{asset_id}") or {}
        if a.get("community_uuid") and a["community_uuid"] != customer.external_id:
            raise LookupError("asset not in this customer")
        recs = idmap.api_records("sekoia", "alert_asset", {**a, "uuid": asset_id})
        return recs[0] if recs else {"type": "alert_asset", "id": asset_id}

    def alert_subjects(self, customer: Customer, alert_id: str) -> dict[str, Any]:
        raw = self._read(f"/v1/sic/alerts/{alert_id}") or {}
        if raw.get("community_uuid") and raw["community_uuid"] != customer.external_id:
            raise LookupError("alert not in this customer")
        alert = self._alert_out(raw)
        created = datetime.fromisoformat(alert["created_at"]) if alert["created_at"] else datetime.now(UTC)
        first = datetime.fromisoformat(alert["first_seen"]) if alert["first_seen"] else created
        job, total = self._job(f'alert_short_ids:"{alert["short_id"]}"', first - timedelta(hours=2),
                               created + timedelta(hours=2), customer)
        events = ((self._read(f"/v1/sic/conf/events/search/jobs/{job}/events", limit=50) or {}).get("items", [])
                  if total else [])
        out: dict[str, list[str]] = {k: [] for k in ("hosts", "accounts", "processes", "command_lines", "ips")}

        def add(key: str, value: Any) -> None:
            if value and str(value) not in out[key] and str(value) not in ("-", "unknown-host"):
                out[key].append(str(value))
        for ev in (json.loads(e) if isinstance(e, str) else e for e in events):
            for k in ("host.name", "destination.host.name"):
                add("hosts", ev.get(k))
            user, domain = ev.get("user.name"), ev.get("user.domain")
            add("accounts", f"{domain}\\{user}" if user and domain and "@" not in user else user)
            add("accounts", ev.get("user.email"))
            add("accounts", ev.get("user.target.name"))
            add("processes", ev.get("process.name") or (ev.get("process.executable") or "").split("\\")[-1])
            add("command_lines", ev.get("process.command_line"))
            for k in ("source.ip", "destination.ip"):
                add("ips", ev.get(k))
        return {**alert, **out, "events": total}

    def list_rules(self) -> list[dict[str, Any]]:
        """Read: detection rules (uuid, name, enabled) that can carry a runbook."""
        return [{"uuid": r.get("uuid"), "name": r.get("name"), "enabled": r.get("enabled"),
                 "severity": r.get("severity")} for r in self._paged("/v1/sic/conf/rules-catalog/rules")]

    def get_runbook(self, rule_uuid: str) -> str:
        return (self._read(f"/v1/sic/conf/rules-catalog/rules/{rule_uuid}/runbook") or {}).get("content") or ""

    def apply_runbook(self, rule_uuid: str, block: str, *, remove: bool = False) -> dict[str, Any]:
        """PLATFORM WRITE (gated): insert / replace (or remove) MasterBlaster's managed block in a rule's runbook,
        leaving everything else untouched. Returns {changed, previous} so the previous text can be restored."""
        from masterblaster.agents.guidance import merge_block, remove_block

        if not self.allow_writes:
            raise ProvisioningDisabled("runbook: writes are disabled for this tenant")
        current = self.get_runbook(rule_uuid)
        new = remove_block(current) if remove else merge_block(current, block)
        if new == current:
            return {"changed": False, "previous": current}
        self._write("PUT", f"/v1/sic/conf/rules-catalog/rules/{rule_uuid}/runbook", "update runbook",
                    json={"content": new})
        return {"changed": True, "previous": current}

    # --- TelemetrySource (read only: search jobs) 
    def _job(self, term: str, start: datetime, end: datetime, customer: Customer) -> tuple[str, int]:
        """Create a search job and wait for it. Returns (job uuid, number of events)."""
        job = self._req("POST", "/v1/sic/conf/events/search/jobs", json={
            "term": term, "term_lang": "dork", "earliest_time": _iso_ms(start), "latest_time": _iso_ms(end),
            "community_uuids": [customer.external_id], "visible": False})
        deadline = time.monotonic() + self.job_timeout
        while True:
            info = self._read(f"/v1/sic/conf/events/search/jobs/{job['uuid']}") or {}
            if info.get("status") == 2:
                return job["uuid"], int(info.get("total") or 0)
            if info.get("status") in (3, 4) or time.monotonic() > deadline:
                raise SekoiaError(f"search job for {term} did not complete (status {info.get('status')})")
            time.sleep(self.poll_seconds)

    def fetch(self, customer: Customer, stream: CanonicalStream, cursor: Cursor | None, until: datetime,
              limit: int = 1000) -> Page:
        """Canonical telemetry records for one customer (community). Each of the stream's queries reads its own time
        window through a search job, paged by offset. Sekoia only pages through the FIRST 1,000 results of a job
        (offset >= 1000 returns nothing even when total is higher, verified live), so a window must hold at most
        ``max_job_events`` (<= 1000) events: it starts at the span that fitted last time (doubling while the data is
        quiet) and is halved until it fits. Rounds start at most every context interval (``context_interval_hours``,
        default 6: the context loop)."""
        terms = telemetry.STREAM_TERMS.get(stream)
        if not terms:
            raise NotImplementedError(f"Sekoia telemetry has no {stream} stream")
        st = json.loads(cursor.value) if cursor else {"i": 0, "since": [None] * len(terms)}
        if st.get("terms", list(terms)) != list(terms) or len(st.get("since", [])) != len(terms):
            st = {"i": 0, "since": [None] * len(terms)}         # the query list changed: start its windows afresh
        st["terms"] = list(terms)
        if st["i"] >= len(terms):                             # previous round complete
            next_at = st.get("next_round_at")
            if next_at and datetime.fromisoformat(next_at) > until:
                return Page([], Cursor(json.dumps(st)), True)
            st["i"] = 0
        i, term = st["i"], terms[st["i"]]
        if not st.get("job"):
            start = (datetime.fromisoformat(st["since"][i]) + timedelta(milliseconds=1) if st["since"][i]
                     else until - timedelta(days=self.backfill_days))
            spans = st.setdefault("span", [None] * len(terms))
            # first window: one hour, not the whole backfill (halving a week of busy data fires a burst of searches
            # the platform answers with HTTP 500); it then grows x2 while the data is quiet
            span = timedelta(seconds=spans[i]) if spans[i] else timedelta(hours=1)
            end = min(until, start + span)
            job, total = self._job(term, start, end, customer)
            while total > self.max_job_events and end - start > timedelta(seconds=1):
                end = start + (end - start) / 2
                job, total = self._job(term, start, end, customer)
            width = (end - start).total_seconds()
            # empty: the next window runs to "now"; quiet: twice as wide; busy: the width that fitted
            spans[i] = ((until - start).total_seconds() if total == 0 else
                        width * 2 if total < self.max_job_events / 4 else width)
            st.update(job=job, offset=0, total=total, win=[start.isoformat(), end.isoformat()])
            if total > self.max_job_events:                   # > 1000 events within one second: the rest is lost
                st["truncated"] = st.get("truncated", 0) + total - self.max_job_events
        raw = []
        if st["offset"] < st["total"]:
            res = self._read(f"/v1/sic/conf/events/search/jobs/{st['job']}/events",
                             limit=min(limit, 1000), offset=st["offset"]) or {}
            raw = [json.loads(e) if isinstance(e, str) else e for e in res.get("items", [])]
        records = [rec for ev in raw for rec in telemetry.to_records(stream, term, ev)]
        st["offset"] += len(raw)
        if not raw or st["offset"] >= st["total"]:          # this window is done
            st["since"][i] = st["win"][1]
            st["job"] = None
            if datetime.fromisoformat(st["win"][1]) >= until:
                st["i"] += 1
                if st["i"] >= len(terms):
                    st["next_round_at"] = (until + timedelta(minutes=self.interval_minutes)).isoformat()
        return Page(records, Cursor(json.dumps(st)), st["i"] >= len(terms))


def _quote(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return '"' + str(value).replace('"', '\\"') + '"'


SIGMA_SEVERITY = {"low": 25, "medium": 50, "high": 75, "critical": 95}


def render_sigma(rule: dict[str, Any]) -> str:
    """SIEM-neutral rule -> Sigma YAML (Sekoia's custom-rule language). Field names are the event fields."""
    lines = [f"title: {json.dumps(rule['name'])}", "status: experimental",
             f"description: {json.dumps(rule.get('description', rule['name']))}",
             "logsource:", "  product: masterblaster", "  service: context", "detection:", "  selection:"]
    for c in rule["conditions"]:
        op = c.get("op", "eq")
        if op == "eq":
            lines.append(f"    {c['field']}: {json.dumps(c['value'])}")
        elif op == "in":
            lines.append(f"    {c['field']}:")
            lines += [f"      - {json.dumps(v)}" for v in c["value"]]
        elif op == "exists":
            lines.append(f"    {c['field']}|exists: true")
        else:
            raise ValueError(f"unsupported operator {op!r}")
    lines += ["  condition: selection", f"level: {rule.get('severity', 'medium')}"]
    return "\n".join(lines) + "\n"


def render_query(conditions: list[dict[str, Any]]) -> str:
    """SIEM-neutral conditions -> Sekoia query. ``{"field", "op": "eq"|"in"|"exists", "value"}``, AND-ed."""
    parts = []
    for c in conditions:
        op = c.get("op", "eq")
        if op == "eq":
            parts.append(f"{c['field']}:{_quote(c['value'])}")
        elif op == "in":
            parts.append(f"{c['field']}:(" + " OR ".join(_quote(v) for v in c["value"]) + ")")
        elif op == "exists":
            parts.append(f"{c['field']}:*")
        else:
            raise ValueError(f"unsupported operator {op!r}")
    return " AND ".join(parts)


def _iso_ms(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
