"""Elastic connector (Elasticsearch + optional Kibana).

Reads (always allowed): templates, pipelines, data streams, API keys by name, counts, Kibana spaces.
Writes (gated by the tenant's ``allow_writes``; refused otherwise): component/index templates, ingest pipeline,
per-customer data stream and customer-limited API key, publishing events, asset criticality.

Layout: one data stream per customer (``logs-masterblaster.context-<customer>``); a customer-limited API key that can
only
write to that data stream is created at provisioning and used for publishing.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

import httpx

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
from . import schema, telemetry

CRITICALITY = {"tier0": "extreme_impact", "critical": "high_impact", "high": "medium_impact",
               "standard": "low_impact", "low": "low_impact"}
SEVERITY_RISK = {"low": 21, "medium": 47, "high": 73, "critical": 99}


class ElasticError(RuntimeError):
    pass


class ElasticConnector:
    siem_type = "elastic"

    def __init__(self, settings: dict[str, Any], *, allow_writes: bool = False,
                 transport: httpx.BaseTransport | None = None):
        self.url = settings["url"].rstrip("/")
        self.kibana_url = (settings.get("kibana_url") or "").rstrip("/") or None
        self.customer_source = settings.get("customer_source") or ("static" if settings.get("customers") else "auto")
        self.static_customers = [s.strip() for s in str(settings.get("customers", "")).split(",") if s.strip()]
        self.telemetry_index = (settings.get("telemetry_index") or "logs-*").strip()
        self.customer_field = (settings.get("customer_field") or "organization.id").strip()
        self.allow_writes = allow_writes
        verify = str(settings.get("verify_tls", "true")).lower() != "false"
        headers, auth = {}, None
        if settings.get("api_key"):
            headers["Authorization"] = f"ApiKey {settings['api_key']}"
        elif settings.get("username"):
            auth = (settings["username"], settings.get("password") or "")
        self._http = httpx.Client(timeout=30, transport=transport, headers=headers, auth=auth, verify=verify)
        # Publishing uses the customer-limited API key ONLY. A separate client without the admin credentials, because
        # client-level auth would otherwise override the per-request Authorization header.
        self._publish_http = httpx.Client(timeout=30, transport=transport, verify=verify)

    # --- identity 
    def capabilities(self) -> set[Capability]:
        caps = {Capability.DIRECTORY, Capability.TELEMETRY, Capability.PUBLISH, Capability.PROVISION,
                Capability.VERIFY,
                Capability.DETECTION_RULES_RENDER, Capability.AGENT_GUIDANCE_RENDER,
                Capability.DETECTION_RULES_APPLY, Capability.AGENT_GUIDANCE_APPLY}
        if self.kibana_url:
            caps.add(Capability.NATIVE_CRITICALITY)
        return caps

    @classmethod
    def settings_schema(cls) -> list[SettingField]:
        return [
            SettingField("url", "API endpoint (Elasticsearch URL)", kind="url"),
            SettingField("api_key", "API key (encoded)", kind="secret", required=False,
                         help="Required unless username + password are given under Advanced"),
            SettingField("kibana_url", "Kibana URL", kind="url", required=False, advanced=True,
                         help="Needed for detection rules, AI Assistant guidance and asset criticality"),
            SettingField("username", "Username", required=False, advanced=True),
            SettingField("password", "Password", kind="secret", required=False, advanced=True),
            SettingField("customer_source", "Customers are", kind="select", required=False, advanced=True,
                         options=("auto", "static", "kibana_spaces"),
                         help="auto: every distinct customer field value in the telemetry"),
            SettingField("customers", "Customer ids (comma separated, when static)", required=False, advanced=True),
            SettingField("verify_tls", "Verify TLS certificates", kind="select", required=False, advanced=True,
                         options=("true", "false")),
            SettingField("telemetry_index", "Telemetry indices", required=False, advanced=True,
                         help="Index pattern holding endpoint and sign-in telemetry (default logs-*)"),
            SettingField("customer_field", "Customer field", required=False, advanced=True,
                         help="Field that tells customers apart in shared indices (default organization.id)"),
        ]

    # --- HTTP helpers 
    def _req(self, method: str, path: str, *, base: str | None = None, ok404: bool = False, **kw) -> Any:
        resp = self._http.request(method, f"{base or self.url}{path}", **kw)
        if ok404 and resp.status_code == 404:
            return None
        if resp.status_code >= 300:
            raise ElasticError(f"{method} {path} -> HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.json() if resp.content else None

    def _write(self, method: str, path: str, what: str, **kw) -> Any:
        """Every platform-changing call goes through here."""
        if not self.allow_writes:
            raise ProvisioningDisabled(f"{what}: writes are disabled for this tenant")
        return self._req(method, path, **kw)

    # --- TenantDirectory (read) 
    def list_customers(self) -> list[Customer]:
        if self.customer_source == "kibana_spaces":
            if not self.kibana_url:
                raise ElasticError("customer_source=kibana_spaces needs kibana_url")
            spaces = self._req("GET", "/api/spaces/space", base=self.kibana_url, headers={"kbn-xsrf": "true"})
            return [Customer(s["id"], s.get("name") or s["id"]) for s in spaces or []]
        if self.customer_source == "auto":
            return self._discover_customers()
        return [Customer(s, s) for s in self.static_customers]

    def _discover_customers(self) -> list[Customer]:
        """Every distinct customer-field value seen in the telemetry over 30 days (named by organization.name)."""
        body = {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-30d"}}},
                "aggs": {"c": {"terms": {"field": self.customer_field, "size": 5000},
                               "aggs": {"n": {"terms": {"field": "organization.name", "size": 1}}}}}}
        res = self._req("POST", f"/{self.telemetry_index}/_search", json=body,
                        params={"ignore_unavailable": "true", "allow_no_indices": "true"}) or {}
        out = []
        for b in res.get("aggregations", {}).get("c", {}).get("buckets", []):
            names = b.get("n", {}).get("buckets", [])
            key = str(b["key"])
            if key.startswith("masterblaster"):
                continue
            out.append(Customer(key, names[0]["key"] if names else key))
        return out

    # --- DestinationProvisioner 
    def _api_key_name(self, data_stream: str) -> str:
        return f"masterblaster-publish-{data_stream}"

    def _find_api_key(self, data_stream: str) -> str | None:
        found = self._req("GET", "/_security/api_key", params={"name": self._api_key_name(data_stream)}) or {}
        live = [k for k in found.get("api_keys", []) if not k.get("invalidated")]
        return live[0]["id"] if live else None

    def plan(self, customer: Customer) -> ProvisioningPlan:
        ds = schema.data_stream_for(customer.external_id)
        version = load().version
        exists, to_create, notes = {}, [], []
        comp = self._req("GET", f"/_component_template/{schema.COMPONENT_TEMPLATE}", ok404=True)
        if comp:
            exists["component_template"] = schema.COMPONENT_TEMPLATE
            meta = comp["component_templates"][0]["component_template"].get("_meta", {})
            if meta.get("schema_version") != version:
                to_create.append("templates_update")
                notes.append(f"templates are at schema v{meta.get('schema_version')}, fields.yml is v{version}")
        else:
            to_create.append("component_template")
        if self._req("GET", f"/_ingest/pipeline/{schema.PIPELINE}", ok404=True):
            exists["pipeline"] = schema.PIPELINE
        else:
            to_create.append("pipeline")
        if self._req("GET", f"/_index_template/{schema.INDEX_TEMPLATE}", ok404=True):
            exists["index_template"] = schema.INDEX_TEMPLATE
        else:
            to_create.append("index_template")
        if self._req("GET", f"/_data_stream/{ds}", ok404=True):
            exists["data_stream"] = ds
        else:
            to_create.append("data_stream")
        key_id = self._find_api_key(ds)
        if key_id:
            exists["api_key_id"] = key_id
        else:
            to_create.append("api_key")
        return ProvisioningPlan(customer, exists=exists, to_create=to_create, notes=notes)

    def apply(self, customer: Customer, plan: ProvisioningPlan) -> Destination:
        ds = schema.data_stream_for(customer.external_id)
        ref, secret = dict(plan.exists), None
        todo = set(plan.to_create)
        if todo & {"component_template", "templates_update"}:
            self._write("PUT", f"/_component_template/{schema.COMPONENT_TEMPLATE}", "component template",
                        json=schema.component_template())
            ref["component_template"] = schema.COMPONENT_TEMPLATE
        if todo & {"pipeline", "templates_update"}:
            self._write("PUT", f"/_ingest/pipeline/{schema.PIPELINE}", "ingest pipeline", json=schema.ingest_pipeline())
            ref["pipeline"] = schema.PIPELINE
        if todo & {"index_template", "templates_update"}:
            self._write("PUT", f"/_index_template/{schema.INDEX_TEMPLATE}", "index template",
                        json=schema.index_template())
            ref["index_template"] = schema.INDEX_TEMPLATE
        if "data_stream" in todo:
            self._write("PUT", f"/_data_stream/{ds}", "data stream")
            ref["data_stream"] = ds
        if "api_key" in todo:
            created = self._write("POST", "/_security/api_key", "customer API key", json={
                "name": self._api_key_name(ds),
                "role_descriptors": {"masterblaster_publish": {
                    "indices": [{"names": [ds], "privileges": ["create_doc", "auto_configure"]}]}},
                "metadata": {"managed_by": "masterblaster", "customer": customer.external_id}})
            ref["api_key_id"], secret = created["id"], created["encoded"]
        reference = {k: ref[k] for k in ("data_stream", "api_key_id") if k in ref}
        return Destination(customer, reference=reference, secret=secret)

    # --- ContextPublisher (write: sends events) 
    def publish(self, customer: Customer, destination: Destination, events: list[dict[str, Any]]) -> list[DeliveryId]:
        if destination.customer.external_id != customer.external_id:
            raise ValueError("destination belongs to another customer")
        if not self.allow_writes:
            raise ProvisioningDisabled("publish: writes are disabled for this tenant")
        ds = destination.reference.get("data_stream") or schema.data_stream_for(customer.external_id)
        lines = []
        for ev in events:
            lines.append(json.dumps({"create": {}}))
            lines.append(json.dumps(ev, default=str))
        if not destination.secret:
            raise ElasticError("no customer API key for this destination; re-run provisioning")
        headers = {"Content-Type": "application/x-ndjson", "Authorization": f"ApiKey {destination.secret}"}
        resp = self._publish_http.post(f"{self.url}/{ds}/_bulk", content="\n".join(lines) + "\n", headers=headers)
        if resp.status_code >= 300:
            raise ElasticError(f"_bulk HTTP {resp.status_code}: {resp.text[:300]}")
        body = resp.json()
        items = [i.get("create", {}) for i in body.get("items", [])]
        errors = [i.get("error") for i in items if i.get("error")]
        if body.get("errors") or errors:
            raise ElasticError(f"_bulk rejected {len(errors)} of {len(items)} events: {str(errors[:1])[:300]}")
        return [DeliveryId(i["_id"]) for i in items]

    # --- DeliveryVerifier (read) 
    def count(self, customer: Customer, snapshot_id: str, since: datetime) -> int:
        ds = schema.data_stream_for(customer.external_id)
        if self._req("POST", f"/{ds}/_refresh", ok404=True) is None:
            return 0
        res = self._req("POST", f"/{ds}/_count", json={"query": {"bool": {"filter": [
            {"term": {"masterblaster.context.snapshot_id": snapshot_id}},
            {"range": {"@timestamp": {"gte": since.isoformat()}}}]}}})
        return int(res.get("count", 0))

    # --- rendering (no platform calls) 
    def render_rules(self, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for r in rules:
            severity = r.get("severity", "medium")
            out.append({"rule_id": f"masterblaster-{r['name'].lower().replace(' ', '-')}", "name": r["name"],
                        "description": r.get("description", r["name"]), "type": "query", "language": "kuery",
                        "query": render_kql(r["conditions"]), "index": [schema.DATA_STREAM_PREFIX + "*"],
                        "severity": severity, "risk_score": SEVERITY_RISK.get(severity, 47),
                        "interval": r.get("interval", "5m"), "from": r.get("lookback", "now-6m"), "enabled": True,
                        "tags": ["MasterBlaster"]})
        return out

    def apply_rules(self, customer: Customer | None, artifacts: list[dict[str, Any]]) -> list[str]:
        """PLATFORM WRITE (gated): create or update Elastic Security detection rules (Kibana detection engine).
        Rules cover every customer's data stream; ``customer`` is accepted for the interface and ignored."""
        if not self.allow_writes:
            raise ProvisioningDisabled("detection rules: writes are disabled for this tenant")
        if not self.kibana_url:
            raise ElasticError("detection rules need kibana_url")
        headers = {"kbn-xsrf": "true", "elastic-api-version": "2023-10-31"}
        done = []
        for rule in artifacts:
            resp = self._http.post(f"{self.kibana_url}/api/detection_engine/rules", json=rule, headers=headers)
            if resp.status_code == 409:                       # exists: update in place (same rule_id)
                resp = self._http.put(f"{self.kibana_url}/api/detection_engine/rules", json=rule, headers=headers)
            if resp.status_code >= 300:
                raise ElasticError(f"detection rule {rule['rule_id']}: HTTP {resp.status_code}: {resp.text[:300]}")
            done.append(rule["rule_id"])
        return done

    def render_conditions(self, conditions: list[dict[str, Any]]) -> str:
        """SIEM-neutral conditions -> this SIEM's search syntax (used for agent guidance)."""
        return render_kql(conditions)

    def render_guidance(self, customer: Customer, guidance_markdown: str) -> str:
        return guidance_markdown

    def apply_guidance(self, customer: Customer | None, rendered: str, name: str = "MasterBlaster context") -> str:
        """PLATFORM WRITE (gated): store the guidance as an Elastic Security AI Assistant system prompt (created, or
        updated by name). The AI Assistant needs an Enterprise licence (or trial) and an LLM connector."""
        if not self.allow_writes:
            raise ProvisioningDisabled("agent guidance: writes are disabled for this tenant")
        if not self.kibana_url:
            raise ElasticError("agent guidance needs kibana_url")
        headers = {"kbn-xsrf": "true", "elastic-api-version": "2023-10-31"}
        base = f"{self.kibana_url}/api/security_ai_assistant/prompts"
        found = self._http.get(f"{base}/_find", params={"per_page": 100, "filter": f'name:"{name}"'}, headers=headers)
        if found.status_code == 403:
            raise ElasticError("this Elastic licence does not include the AI Assistant (Enterprise or trial needed)")
        if found.status_code >= 300:
            raise ElasticError(f"AI Assistant prompts: HTTP {found.status_code}: {found.text[:200]}")
        existing = next((p for p in found.json().get("data", []) if p.get("name") == name), None)
        action = ({"update": [{"id": existing["id"], "content": rendered}]} if existing else
                  {"create": [{"name": name, "content": rendered, "promptType": "system",
                               "isNewConversationDefault": False}]})
        resp = self._http.post(f"{base}/_bulk_action", json=action, headers=headers)
        if resp.status_code >= 300:
            raise ElasticError(f"AI Assistant prompt: HTTP {resp.status_code}: {resp.text[:200]}")
        return "updated" if existing else "created"

    # --- NativeEnrichment (write, needs Kibana) 
    def push_criticality(self, customer: Customer, items: list[dict[str, str]]) -> None:
        if not self.kibana_url:
            raise ElasticError("asset criticality needs kibana_url")
        for item in items:
            self._write("POST", "/api/asset_criticality", "asset criticality", base=self.kibana_url,
                        headers={"kbn-xsrf": "true", "elastic-api-version": "2023-10-31"},
                        json={"id_field": item["id_field"], "id_value": item["id_value"],
                              "criticality_level": CRITICALITY[item["criticality"]]})

    # --- TelemetrySource (read) 
    def fetch(self, customer: Customer, stream: CanonicalStream, cursor: Cursor | None, until: datetime,
              limit: int = 1000) -> Page:
        """Canonical telemetry records, oldest first. Cursor = last @timestamp + the ids already returned at it
        (ties across pages are neither skipped nor repeated)."""
        filters = telemetry.stream_filter(stream) + [{"term": {self.customer_field: customer.external_id}}]
        state = json.loads(cursor.value) if cursor else {}
        seen = set(state.get("ids", []))
        rng: dict[str, str] = {"lte": until.isoformat()}
        if state.get("ts"):
            rng["gte"] = state["ts"]
        size = limit + len(seen)
        body = {"size": size, "track_total_hits": False,
                "query": {"bool": {"filter": [*filters, {"range": {"@timestamp": rng}}]}},
                "sort": [{"@timestamp": {"order": "asc", "format": "strict_date_optional_time_nanos"}}]}
        res = self._req("POST", f"/{self.telemetry_index}/_search", json=body,
                        params={"ignore_unavailable": "true", "allow_no_indices": "true"})
        raw = res.get("hits", {}).get("hits", [])
        hits = [h for h in raw if h["_id"] not in seen][:limit]
        items = [r for h in hits if (r := telemetry.to_record(stream, h["_source"])) is not None]
        if not hits:
            return Page(items, cursor, True)
        last = hits[-1]["sort"][0]
        ids = [h["_id"] for h in hits if h["sort"][0] == last] + (sorted(seen) if last == state.get("ts") else [])
        return Page(items, Cursor(json.dumps({"ts": last, "ids": ids})), len(raw) < size)

    def load_demo_telemetry(self, customer: Customer, records: list[dict], namespace: str = "mbdemo") -> int:
        """PLATFORM WRITE (gated): index canonical records as integration-shaped ECS documents, for demos and
        tests on a test stack. Returns the number of documents indexed."""
        hostnames = {r["host_id"]: r["hostname"] for r in records if r.get("host_id")}
        hostnames.update({r["dest_host_id"]: r["dest_hostname"] for r in records if r.get("dest_host_id")})
        lines: dict[str, list[str]] = {}
        for rec in records:
            _, doc = telemetry.to_document(rec, customer.external_id, self.customer_field, hostnames)
            ds = f"logs-{doc['event']['dataset']}-{namespace}"
            lines.setdefault(ds, []).extend([json.dumps({"create": {}}), json.dumps(doc, default=str)])
        total = 0
        for ds, body in lines.items():
            res = self._write("POST", f"/{ds}/_bulk", "demo telemetry", content="\n".join(body) + "\n",
                              params={"refresh": "true"}, headers={"Content-Type": "application/x-ndjson"})
            if res.get("errors"):
                err = next(i["create"]["error"] for i in res["items"] if i["create"].get("error"))
                raise ElasticError(f"demo telemetry rejected in {ds}: {str(err)[:300]}")
            total += len(res.get("items", []))
        return total


def _kql_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return '"' + str(value).replace('"', '\\"') + '"'


def render_kql(conditions: list[dict[str, Any]]) -> str:
    """SIEM-neutral conditions -> KQL, AND-ed."""
    parts = []
    for c in conditions:
        op = c.get("op", "eq")
        if op == "eq":
            parts.append(f"{c['field']} : {_kql_value(c['value'])}")
        elif op == "in":
            parts.append(f"{c['field']} : (" + " or ".join(_kql_value(v) for v in c["value"]) + ")")
        elif op == "exists":
            parts.append(f"{c['field']} : *")
        else:
            raise ValueError(f"unsupported operator {op!r}")
    return " and ".join(parts)
