# SIEM connectors — MasterBlaster is SIEM-agnostic

**Requirement (2026-11-18):** MasterBlaster must not depend on Sekoia. Every interaction with a SIEM goes through a
connector interface, so pointing MasterBlaster at another SIEM means configuring (or writing) a connector — never
changing the core. **Sekoia and Elastic are both supported from the start**, and Elastic is used as the second test
target to keep the core honest.

## Design rules
1. **Core never imports a SIEM.** Only `connectors/<siem>/` knows about Sekoia, Elastic, etc. Core, business,
   machine, correlate and publish talk to the interfaces below.
2. **One canonical data shape.** Events are ECS + the `masterblaster.context.*` namespace (vendor-neutral; ECS is
   native to Elastic and the base of Sekoia's taxonomy). Connectors handle *transport and registration*, not meaning.
3. **One schema source.** `schema/fields.yml` is the single definition of the custom fields. Each connector
   *generates* its own artefacts from it: a Sekoia custom format (parser + taxonomy + smart descriptions), an Elastic
   index template + ingest pipeline. No hand-maintained per-SIEM copies.
4. **Capabilities, not assumptions.** Each connector declares what it supports; features degrade gracefully
   (e.g. a SIEM without an AI agent simply skips agent guidance).
5. **Writes are gated.** Provisioning and agent-guidance writes stay behind an off-by-default switch per tenant,
   regardless of SIEM.
6. **Push only.** No connector ever exposes MasterBlaster to inbound calls from the SIEM.

## Vocabulary: tenant and customer
SIEM-neutral words used throughout the core:

| Core term | Sekoia | Elastic |
|---|---|---|
| **Tenant** — one tenant | a Sekoia workspace + region + API key | an Elasticsearch/Kibana deployment + API key |
| **Customer** — one customer partition | a (sub-)community | a Kibana space, or a configured customer key (`organization.id`) with its own data stream |

MSP partners own customers. In the UI the word can be localised per SIEM ("community" for Sekoia).

## The interfaces
```python
class TenantDirectory(Protocol):          # 1. who are the customers?
    def list_customers(self) -> list[Customer]: ...

class TelemetrySource(Protocol):          # 2. machine side reads
    def fetch(self, customer: Customer, stream: CanonicalStream, cursor: Cursor | None,
              until: datetime, limit: int = 1000) -> Page[CanonicalEvent]: ...
    # optional, preferred when present (connectors/catalog.py, docs/TELEMETRY.md "Query catalog"):
    def summary_queries(self) -> set[LogicalQuery]: ...           # the logical queries it answers natively
    def summarize(self, customer: Customer, query: LogicalQuery, start: datetime, end: datetime) -> Summary: ...
    # CanonicalStream: authentication, process_start, network_connection, sign_in, directory_change, ...
    # Each connector owns its query templates (Sekoia dork/search job; Elastic ES|QL or Query DSL) and maps raw
    # results to CanonicalEvent. Cursors are opaque to the core (search job + offset, search_after, ...).

class ContextPublisher(Protocol):         # 3. push context
    def publish(self, customer: Customer, destination: Destination, events: list[ContextEvent]) -> list[DeliveryId]: ...

class DestinationProvisioner(Protocol):   # 4. make the destination exist (gated); plan() also reports schema drift
    def plan(self, customer: Customer) -> ProvisioningPlan: ...          # read-only: what exists, what would be created
    def apply(self, customer: Customer, plan: ProvisioningPlan) -> Destination: ...

class DeliveryVerifier(Protocol):         # 5. read-back
    def count(self, customer: Customer, snapshot_id: str, since: datetime) -> int: ...

class AgentGuidance(Protocol):            # 6. teach the SIEM's AI agent (optional, gated)
    def render_guidance(self, customer: Customer, guidance_markdown: str) -> str: ...  # always: text to paste
    def apply_guidance(self, customer: Customer, rendered: str) -> None: ...  # only if the SIEM has an API

class AlertSource(Protocol):              # read the SIEM's alerts (read only)
    def list_alerts(self, customer: Customer, days: int = 7, limit: int = 100) -> list[dict]: ...
    def alert_subjects(self, customer: Customer, alert_id: str) -> dict: ...
    def alerts_changed(self, customer: Customer, start: datetime, end: datetime) -> list[dict]: ...  # `alert` records
    def asset(self, customer: Customer, asset_id: str) -> dict: ...                  # an `alert_asset` record

class NativeEnrichment(Protocol):         # 7. optional: write into native SIEM features
    def push_criticality(self, customer: Customer, items: list[CriticalityItem]) -> None: ...

class DetectionContent(Protocol):         # 8. native alert rules on MasterBlaster events (gated)
    def render_rules(self, rules: list[RuleDefinition]) -> list[RuleArtifact]: ...   # SIEM-neutral -> SIEM syntax
    def apply_rules(self, customer: Customer | None, artifacts: list[RuleArtifact]) -> None: ...  # approved per tenant
```
Every connector also returns `capabilities()` (from `directory`, `telemetry`, `publish`, `provision`, `verify`,
`agent_guidance:render`, `agent_guidance:apply`, `native_criticality`, `detection_rules:render`,
`detection_rules:apply`, `runbooks`, `alerts`) and a `settings_schema()` that the
Settings UI renders, so adding a SIEM adds its own settings form without UI code changes.

BloodHound is a **source**, not a SIEM connector: MasterBlaster pulls it directly per customer, whatever SIEM the
tenant uses, on the same context loop as the SIEM's telemetry. So a customer has two inputs: the SIEM (events) and
BloodHound (directory state). See [POSTURE_CHANGES.md](POSTURE_CHANGES.md).

## Sekoia and Elastic side by side
| Interface | Sekoia connector | Elastic connector |
|---|---|---|
| TenantDirectory | `GET /v1/communities` + `/{parent}/sub-communities` | Kibana `GET /api/spaces/space`, or customers configured manually |
| TelemetrySource | search jobs (`/v1/sic/conf/events/search/jobs`), 1000-event pages, watermark | ES\|QL / `_search` with PIT + `search_after`, data streams `logs-*` |
| Summaries (query catalog) | SOL via `/v1/notebooks/queries/runs`, grouped and count-checked: all six logical queries; `summarize_many` batches a tenant's customers in one query | none yet (raw path); ES\|QL `STATS … BY` is the natural translator |
| ContextPublisher | `POST {intake}/jsons` with the customer's intake key | `POST /_bulk` into `logs-masterblaster.context-<customer>` with a customer-limited API key |
| DestinationProvisioner | custom format (`/v1/ingest/formats/`), reuse entity, intake (`/v1/sic/conf/intakes`) | component + index template, ingest pipeline, data stream, scoped API key |
| Schema from `fields.yml` | parser YAML + taxonomy + smart descriptions | mappings + ingest pipeline (sets `@timestamp`, `event.ingested`) |
| DeliveryVerifier | event search on `masterblaster.context.snapshot_id` | `_count` on the same field |
| AgentGuidance | render Roy instructions (UI paste); runbook `PUT` (gated) | Elastic AI Assistant knowledge-base entries (API) |
| NativeEnrichment | — | Entity Analytics **asset criticality** API (`extreme/high/medium/low_impact`) |
| DetectionContent | custom detection rules (Sekoia query syntax) on `posture_change` events | Elastic Security custom query rules (KQL), risk score from `severity_hint` |
| Known quirks | sub-communities, name suffixes, `entity_uuid` required, parser changes take minutes to propagate | API key privileges per space, ILM/retention per data stream, licence tier for some Security features |

Criticality mapping for Elastic's native field: `tier0` → `extreme_impact`, `critical` → `high_impact`,
`high` → `medium_impact`, `standard`/`low` → `low_impact`.

## Adding another SIEM (e.g. Splunk, Sentinel, QRadar)
1. Create `connectors/<name>/` implementing the interfaces it can support.
2. Generate its schema artefacts from `schema/fields.yml`.
3. Declare `capabilities()` and `settings_schema()`.
3a. Optional but preferred: translate the logical queries of `connectors/catalog.py` (`summary_queries()` +
   `summarize()`) and pass `tests/test_summaries.py`'s parity contract (native == fold(raw)). Streams it does not
   translate fall back to raw `fetch`.
3b. Sources (identity providers and EDRs): add a block for the new SIEM to each mapping in
   `masterblaster/normalization/sources/*.yml` (how the source is recognized and where its fields land in that SIEM) and
   generate its queries from them, as `connectors/sekoia/summaries.py` and `telemetry.py` do
   ([ADDING_A_SOURCE.md](ADDING_A_SOURCE.md)).
3c. Alerts (`alerts` capability): add a block for the new SIEM to `masterblaster/normalization/sources/siem_alerts.yml`; `alerts_changed` /
   `asset` call the SIEM's alert API and return `mapping.api_records(<siem>, "alert" | "alert_asset", obj)`
   ([ALERT_SCHEMA.md](ALERT_SCHEMA.md)).
4. Pass the **connector contract tests** (`tests/contract/`): the same suite every connector runs — publish →
   verify round-trip, idempotent provisioning plan, cursor resumption, customer isolation, gated writes refuse by default.
5. Register it: an entry point in the `masterblaster.connectors` group, `registry.register(<siem_type>, cls)`, or
   (built in) a line in `_BUILTIN` in `connectors/registry.py`. It then appears in Settings as a SIEM type for a new tenant.

## Testing
- **Fake connector** (in-memory) for all core unit tests: no network, deterministic.
- **Local Elastic stack** for integration tests: a Compose profile `elastic` runs Elasticsearch + Kibana (single
  node, security on, self-signed), seeded with the demo telemetry generators from MasterBlaster 1.x. Contract tests
  run against it in CI.
- **Sekoia** contract tests run only against an approved test tenant/community, on demand, never in CI by default.
- Some Elastic Security features (e.g. risk scoring on top of asset criticality) need a higher licence tier; the
  local stack can use a trial licence for those tests. Treat them as optional capabilities.

## Implementation status (Phase 2)
| | Sekoia (`connectors/sekoia/`) | Elastic (`connectors/elastic/`) |
|---|---|---|
| Directory | communities + sub-communities (optional parent filter) | static list or Kibana spaces |
| Schema artefacts | `schema.py`: parser, taxonomy, smart descriptions from `fields.yml` | `schema.py`: component + index template, ingest pipeline from `fields.yml` |
| Plan (read) | finds format / intake / entity; detects schema drift → `format_update` | finds templates / pipeline / data stream / customer key; detects schema version → `templates_update` |
| Apply (gated) | create/update format (+ smart descriptions), create intake on the existing entity | put templates + pipeline, create data stream, create a **customer-limited** API key |
| Publish (gated) | `/jsons` with the customer's intake key (`@timestamp` copied to `timestamp`) | `_bulk` with the customer key only (separate client, never the admin credentials) |
| Verify (read) | search job on `masterblaster.context.snapshot_id` | `_refresh` + `_count` |
| Rules | render: Sigma + query; apply (gated): rules catalog, `type: sigma` | render: KQL query rules; apply (gated): Kibana detection engine |
| Extra (read) | `parse_preview()` validates generated artefacts on the parse endpoint | — |
| Native enrichment | — | asset criticality (gated, needs Kibana) |
| Telemetry | ✅ search jobs, paged + windowed (docs/TELEMETRY.md) | ✅ (Defend / Windows / Azure shapes; docs/TELEMETRY.md) |

SIEM-neutral rule conditions are `{"field", "op": "eq"|"in"|"exists", "value"}`, AND-ed; each connector renders them.
