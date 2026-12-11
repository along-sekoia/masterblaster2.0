# MasterBlaster 2.0 — Roadmap

Build order for MasterBlaster 2.0 (Machine Derived + Business Context, SIEM-agnostic, multi-tenant). Each phase
ends with passing tests, a clean secrets/customer-data scan, updated docs, and a pushed commit. Architecture:
[PROPOSAL.md](PROPOSAL.md) · connectors: [CONNECTORS.md](CONNECTORS.md) · data model: [CORE_MODEL.md](CORE_MODEL.md).

## Status
| Phase | Name | Status | Commit |
|---|---|---|---|
| 0 | Foundations | ✅ done 2026-11-19 | `3b3fc28` |
| 1 | Core spine | ✅ done 2026-11-19 | `7461078` |
| 2 | SIEM connectors (Sekoia + Elastic) | ✅ done 2026-11-19 | `96e49b9` |
| 3 | Business Context | ✅ done 2026-11-19 | `2a32bce` |
| 4 | Publish | ✅ done 2026-11-19 (local Elastic; Sekoia pilot awaits sign-off) | `b2eb6e2` |
| 5 | Machine Derived | ✅ done 2026-11-19 (5a fact store + Elastic, 5b Sekoia, 5c BloodHound/Graph + posture changes) | `0705730` (5a), `4124019` (5b), `7db2754` (5c) |
| 6 | Correlate | ✅ done 2026-11-19 (judged observed access + posture, profiles, starter rules; Elastic rule alerts live) | `9171eca` |
| 7 | AI agents and pilot | 🔄 pilot live 2026-11-20 on one Sekoia customer (context published, starter rules + runbook blocks on, Roy on); evidence review pending. Since: query catalog + SOL summaries, concurrent pipes, identity schema + mappings, Entra risk, directory changes | `d946e04`, `c6ffb29`, `25a3f3f`, `79c87d1`, `9682087`, `9539ef6`, `f011b58`, `ec5d59c` |
| 8 | Production readiness | ⏸ paused 2026-11-19 for user testing | |

Since the pilot started (2026-11-20), each described under "Done" below:
- **Query catalog:** every data request is a logical query with a per-SIEM translator; Sekoia answers with grouped
  SOL summaries checked against its own counts (no event downloads), raw events as the fallback.
- **Normalization:** one vendor-neutral schema each for identities, hosts, alerts and directory posture; each source
  is a mapping file, not code. Entra ID and Office 365 are verified; Okta, Google Workspace and Duo are drafted from
  Sekoia's parser definitions.
- **Collection:** one concurrent pipe per stream; directory changes from both audit logs; the SIEM's alerts are
  collected and linked into blast radius.
- **Scheduler:** each job runs when due, with leases and fail-over, resume from checkpoints and retries with
  back-off; one worker per tenant is possible.
- **Efficiency:** a tenant's customers share one SOL query per window, parallel queries, adaptive windows, run history.
- **Web UI:** a collapsible menu of functional areas, a customer switcher, "Needs attention" lists, and host /
  identity pages led by "What to know".

## Decisions
| Decision | Status |
|---|---|
| New repository for 2.0 | decided (this repo) |
| SIEM-agnostic connectors; Sekoia + Elastic supported | decided |
| Multi-tenant (several tenants, many customers each) | decided |
| MSP partners curate their own customers | decided |
| Business vocabulary | approved starting point |
| BloodHound pulled directly; posture changes alert natively in the SIEM | decided |
| Secrets: Docker file secrets for bootstrap, encrypted DB for SIEM credentials | decided |
| Database: PostgreSQL 16, SQLAlchemy 2.0 + Alembic, row-level security per customer | decided |
| Optimized for one tenant with many customers; tenants scale linearly; one worker per tenant possible (`MB_WORKER_TENANT`) | decided |
| Every data request is a logical query + per-SIEM translator (native summary, else raw, else unavailable) | decided |
| Identity sources normalized into one schema through per-source mapping files | decided |

**Focus (2026-11-20): Sekoia.** Further work on the **Elastic connector is on hold**: no new Elastic features, and
its tests (pytest marker `elastic`) are skipped unless `MB_TEST_ELASTIC_RESUME=1`. The code stays, the connector
contract and the SIEM-agnostic rule (no SIEM imports outside `masterblaster/connectors/`) still apply, and tests
covering both SIEMs keep running, so Elastic can resume without rework. The local Elastic demo customer's
collection is off (2026-11-22).

**Design (2026-11-22): optimized for one tenant.** MasterBlaster is built for a single tenant (one tenant)
holding many customers. Several tenants stay selectable, and load grows linearly with them; no batching across
tenants is attempted.

**Staged (not built):**
- **Per-tenant supervisor.** One worker per tenant is already possible (`MB_WORKER_TENANT`, see the scheduler entry
  below); not built: a supervisor that starts and restarts one worker per tenant automatically, so a slow or failing
  tenant never delays another without manual set-up.

(Many customers per query and dropping the per-identity sign-in lookups, staged here before, are done: see the
efficiency and "latest sign-in" entries below.)

**Done 2026-11-22:** Entra risk events (`UserRiskEvents`) are collected (`RISK_SUMMARY`), stored per identity, shown on
the identity page and carried in identity profiles (docs/TELEMETRY.md, "Identity risk").
**Done 2026-11-22:** canonical identity schema (docs/IDENTITY_SCHEMA.md) and per-source mapping files
(docs/ADDING_A_SOURCE.md). Entra ID and Office 365 rebuilt as mappings (identical records on 2,024 real events,
identical daily totals); Okta, Google Workspace and Duo drafted from Sekoia's parser definitions. **Next:** verify the
drafts when Google Workspace and Okta data arrive.
**Done 2026-11-22:** Office 365 sign-ins tightened to logon operations; Office 365 directory changes collected (group
membership, app consent; `directory_change` stream, live totals equal Sekoia's counts). Built on generated data: re-check
operation names and field layout on the first real tenant.
**Done 2026-11-22:** Entra audit log (membership added / removed, account created, password changed) and account
changes from both audit logs (Office 365 "Update user", ...: property names, enabled state; values not kept). Live
totals for a pilot day equal Sekoia's counts for every operation (57,070 changes).

**Done 2026-11-22:** the context loop: telemetry is read per stream every `context_interval_hours` (tenant
setting, default 6; backlogs keep going every tick, failures retry after 15 min); BloodHound pulls on the same
interval. No separate alert loop. The Microsoft Graph source was removed (redundant: Entra state comes from
BloodHound, Entra changes from the SIEM audit logs).
**Done 2026-11-22:** event-driven publishing: a customer is reconciled only after its context loop collected, a
user edit, a time-bound start / end, a due snapshot, or one context interval without any; delivery / verification
only while work waits. Quiet ticks rebuild and call nothing (live: 0 SIEM calls between collections).
**Done 2026-11-22:** the per-identity "latest sign-in" snapshot is dropped (its SOL query, the MFA / conditional
access / protocol / address fields in the schema and mappings, the identity_fact columns: migration 0011, the MFA
sentence of the summary, the page and alert-view fields). Per-sign-in details stay in the SIEM; no per-identity
queries remain in collection.

**Done 2026-11-22:**
- **Alerts in collection:** the SIEM's alerts are read on the context loop (by update time, status changes
  included), their assets resolved once to hosts / identities (Sekoia: alert `assets` + the asset API; `alert_short_ids`
  is not queryable in SOL), stored (migration 0013) and linked into blast radius: open alerts on an entity and on what
  it reaches add `alerts:open` / `alerts:open_high` / `alerts:open_in_reach` to its profile (a change re-sends it).
  Entity pages list linked alerts; the alert view reads stored links before asking the SIEM.
- **Audit-log alerts:** directory changes can become posture changes (migration 0014: `origin`), judged and
  published like BloodHound's, controlled by the tenant's `audit_change_alerts` (off by default;
  privileged; all), with freshness, grouping and de-duplication against BloodHound in both directions.
- **Re-collection (re-index):** Operations → Pipeline → "Re-collect" with a days field (and the API) clears a customer's
  collected context and reads it again from N days back.
- **Incomplete windows** are a note (`telemetry_watermark.last_note`), no longer an error that retries.
- **Clean-up:** the per-source interval column and the Graph source kind are gone (migration 0012), the legacy
  `telemetry_interval_minutes` setting is removed, a sign-in's MFA method no longer becomes a stored "method used",
  the idle Elastic containers are stopped (the `elastic` compose profile starts them). The raw Sekoia search path
  stays as the tested fallback.

**Done 2026-11-22: host schema.** Processes, network connections and log-ons follow a canonical host schema
(docs/HOST_SCHEMA.md, `masterblaster/schema/host.yml`) filled by mapping files like the identity sources:
`ecs_endpoint.yml` (generic `fallback`: Defender XDR, Windows logs, any EDR Sekoia parses into ECS) and
`crowdstrike_falcon.yml`. Every Sekoia query and search term is now generated from mappings; the hand-written
Defender / CrowdStrike / Windows parsing and SOL are gone. Adding an EDR is one file (a made-up EDR proves it in
`tests/test_host_mapping.py`); one Sekoia parses into ECS needs none. Same records as before event by event;
the one behaviour change: a CrowdStrike event tagged `event.category: process` is now read once (its own source), not
also by the generic one.

**Done 2026-11-22: alert schema.** The SIEM's alerts and the assets they name are canonical records
(docs/ALERT_SCHEMA.md, `masterblaster/schema/alert.yml`: `alert`, `alert_asset`), built from the SIEM's API objects
by `masterblaster/normalization/sources/siem_alerts.yml` (one block per SIEM; API objects flattened and mapped by the same engine as events).
Statuses become a canonical `state` (open / closed, migration 0015); collection, links and blast radius read only
canonical fields. Live check on Mercator: 254 alerts and their assets identical to the replaced connector code.

**Done 2026-11-22: schema gaps closed.** Directory posture is a canonical schema (docs/POSTURE_SCHEMA.md,
`masterblaster/schema/posture.yml`): directory tools are registered adapters (`sources/directory.py`) whose pulls
return posture records, checked against the schema (invalid facts dropped and counted); BloodHound is the first.
Host records can be posted in the schema (`masterblaster.host.*`, like `masterblaster.identity.*`). The mapping
package is `masterblaster/normalization/` (was `masterblaster/identity/`): it holds every source, not only identity.
The schema now covers everything MasterBlaster collects: identity, host, alert and posture records.

**Done 2026-11-22: terminology.** MasterBlaster says tenant (a SIEM workspace) and customer (Sekoia: a community)
everywhere: UI, API (`/customers/...`), code, database (migration 0016: `customer`, `customer_id`, row-level security
`mb_customer_allowed`), docs (README, "Terminology"). Vendor terms remain only where they name the vendor's API or UI.
The published field followed (schema v4): `masterblaster.context.scope_id` -> `masterblaster.context.customer_id`,
the Sekoia format updated first (approved), events sent before carry the old name.

**Done 2026-11-23: scheduler (scale, step 1).** The worker's 30-second poll is gone: a durable schedule
(docs/SCHEDULER.md, migration 0017) runs each job when it is due: per customer collection, per source directory pull,
per customer publishing. The worker sleeps until the next job and wakes on Postgres notifications (a user edit, a
finished collection, configuration changes, "Run now"). Leases (fail-over: a stopped worker's jobs are taken over),
resume from checkpoints (a SOL query resumes at the page it stopped on; finished queries, alert pages and BloodHound
answers are not asked again), retries with back-off, time-sliced backfills, N jobs at a time, optional one worker per
tenant (`MB_WORKER_TENANT`). Publishing is its own job, triggered by collection and edits (no longer after a pass over
all customers). Operations → Schedule shows and runs jobs.

**Done 2026-11-23: efficiency (scale, step 2).** Batched customers (a tenant's due collect jobs share one SOL query
per spec and window, split back per customer; windows on a 15-minute grid), presence from one dialect count per
window, completeness counts only near the row cap (verified first on live data), adaptive polling, parallel queries
(3 per stream window), adaptive windows (1 h to 7 days), adaptive interval for empty streams (up to 4x, 24 h), grouped
Entra membership changes, bulk alert writes, a sized thread pool, and a run history (`job_run`, migration 0019) with
SOL counters. Live check on Mercator, one day, every logical query: identical results, SOL runs 49 -> 19, time
215 s -> 65 s (one customer; batching saves more as customers are added). docs/SCHEDULER.md, "Efficiency".

**Done 2026-11-23, continued 2026-12-09: web UI overhaul.** A light, collapsible left menu of functional areas
(Overview; Assets: Hosts, Identities, Applications, Directory groups; Business context: Expected access, Time-bound
context; Signals: Alerts, Posture changes, Approvals; then Publishing & sources, Operations / Team, API tokens). The
customer is the first crumb of the top bar: a switcher (Ctrl+K) that is remembered in the session, so it stays out of
the way. Host and identity pages lead with "What to know" (gaps first), who logs on, a "What happened" timeline and the
blast radius; labels are edited in a side sheet. Entity lists open on "Needs attention", each row saying why.
Administration is now **Operations** (Pipeline, Tenants, Partners, People, Schedule, Import); the importer is
"Import" (`python -m masterblaster.cli import`).

**Open (staged, not built):**
- **Tenant-level views:** trends across a tenant's customers (MasterBlaster works per customer today).
- **Scale (next):** watch the run history on real tenants (batch sizes, splits with many customers per query);
  Sekoia publishes no rate-limit headers, so tune `MB_COLLECT_BATCH` / `MB_SOL_PARALLEL` / `MB_WORKER_CONCURRENCY`
  from measurements; a multi-customer split was verified with the test SIEM only (one pilot customer has data). Alert asset lookups already run 8 at a time,
  at most 200 per collection run (a larger first backfill drains over the next runs; Mercator's 141 resolved at once).
- **Needs real data:** verify the Entra / Office 365 audit-log mappings (operation names with trailing periods,
  initiator field, more operations than the generated data has) and the Okta / Google Workspace / Duo drafts.
- Optional: rename the internal 1.x record fields (`identity_alias`, `stream`) to the schema's names.

## Platform access rules (all phases)
- **Reads are allowed:** listing customers, intakes, formats and entities; event searches; parse/validate endpoints that
  store nothing; connection tests.
- **Writes need explicit approval, every time:** creating/changing/deleting intakes, formats, entities, index
  templates, data streams, API keys, detection rules, runbooks or agent instructions, and pushing events. In code,
  every write sits behind the tenant's `allow_writes` gate (off by default) and refuses to run otherwise.
- **Push only:** the SIEM never calls MasterBlaster.
- **Nothing leaves this machine unscanned:** the pre-push hook checks secrets and the local customer deny-list.

---

## Phase 0 — Foundations ✅
Repo skeleton for the agreed modules; Compose stack (Postgres 16, migrate, API, worker, HTTPS proxy) plus the local
Elastic profile; SQLAlchemy 2.0 + Alembic; row-level security helper and the non-superuser runtime role; hybrid
secrets (Docker file secrets + `SecretBox` in the DB); connector interfaces, registry, fake connector and the
contract-test suite; CI and the pre-push scan. See [DEVELOPMENT.md](DEVELOPMENT.md).

## Phase 1 — Core spine ✅
Tenants (validated settings, encrypted credentials, gated writes), partners, customers (synced from the connector
directory), SOC and partner roles with `session_for()` enforcing customer visibility, the entity model with tolerant
alias resolution (weak forms never merge distinct entities), known addresses, append-only audit, and
`schema/fields.yml`. See [CORE_MODEL.md](CORE_MODEL.md).

## Phase 2 — SIEM connectors (Sekoia + Elastic) ✅
**Goal:** both SIEMs reachable through the same interfaces; the core stays SIEM-free.

**Result (2026-11-19):**
- Both connectors implemented and registered; every platform-changing call goes through one gated `_write()`.
- Schema artefacts are generated from `fields.yml` and tested to cover every field (Sekoia parser/taxonomy/smart
  descriptions; Elastic mappings, index template, ingest pipeline).
- **Elastic:** full contract suite passes **live** against the local stack (provision → publish → verify →
  isolation), plus typed-search and ingest-pipeline checks; a customer's API key cannot write to another customer.
- **Sekoia:** full contract suite passes against a stateful fake API; **live read-only checks pass** against the real
  tenant: 231 communities (230 customer sub-communities), plan for the pilot customer detects the existing
  format/intake/entity and **19 fields missing** from the deployed format (→ `format_update`), the generated v2 parser
  validates on the platform's parse endpoint, and verification counts a delivered snapshot exactly (94).
- Bug caught by tests: Elastic publishing would have used the admin credentials instead of the customer key (client-level
  auth overrode the request header). Publishing now uses a separate client and refuses without a customer key.
- **Not done (needs your approval — a platform write):** applying `format_update` to the pilot customer's Sekoia format.
- **Moved to Phase 4:** the "probe after schema change" step (it belongs to the publish flow).

Build, for **each** connector (`connectors/sekoia/`, `connectors/elastic/`):
- `settings_schema()` (Sekoia: region/URLs + API key; Elastic: URL + API key / Kibana URL) and `capabilities()`.
- **TenantDirectory:** Sekoia communities + sub-communities (suffix-tolerant names); Elastic spaces or configured customers.
- **Schema artefacts generated from `fields.yml`:** Sekoia custom format (parser, taxonomy, smart descriptions);
  Elastic component/index template + ingest pipeline. Generated, never hand-edited; snapshot-tested.
- **DestinationProvisioner** (`plan` read-only, `apply` gated): Sekoia format + intake on the customer's existing entity;
  Elastic template + pipeline + data stream + customer-limited API key. Includes the "probe after schema change" step.
- **ContextPublisher:** Sekoia `/jsons` per customer intake key; Elastic `_bulk` into the customer's data stream.
- **DeliveryVerifier:** count by `snapshot_id` (Sekoia search job; Elastic `_count`).
- **DetectionContent / AgentGuidance:** `render` only in this phase (rule queries and agent text); `apply` gated.
- **NativeEnrichment (Elastic):** asset criticality mapping, gated.

Tests:
- Unit tests with recorded/mocked HTTP for both connectors (no network).
- **Elastic:** full contract suite against the local stack (provision → publish → verify → isolation).
- **Sekoia (live, read-only, allowed):** directory listing, plan, format parse of generated artefacts, verify counts.
- **Sekoia (live writes):** only after approval, in a test customer you choose.

**Exit:** Elastic passes the full contract suite locally; Sekoia passes the read-only contract checks live and the
full suite against mocks; tenant setup works from code (UI comes in Phase 3).

## Phase 3 — Business Context
**Goal:** partners curate their own customers using the approved vocabulary ([BUSINESS_VOCABULARY.md](BUSINESS_VOCABULARY.md)).

- Tables + migration: labels on entities (criticality, asset role, identity type, sensitivity, app trust,
  ownership), expected-access **rules**, **time-bound context** (maintenance window, travel, change, open case, note),
  all scoped and row-secured; versioning and history.
- **Approval workflow:** SOC approval required for `tier0`/`critical` changes and break-glass/rule deletions.
- **Web UI and REST API** (port and evolve the legacy context tool's interface): sign-in, tenants / customers, entities with labels,
  rules, time-bound context, history; partner users see only their customers; Settings for tenants (SOC admin).
- **Importer:** maps today's legacy context data with the vocabulary mapping table (dry run first; idempotent).

**Exit:** a partner user can curate their customer end to end in the UI; a partner cannot see or touch another partner's
data (tested in UI, API and database); legacy context data imports with a reviewable report.

## Phase 4 — Publish
**Goal:** business context reaches each enabled customer's SIEM destination reliably.

- Event builders (from `fields.yml`): per-record events, per-customer digest, snapshot markers; full state per event,
  `record_id` + `version`, explicit revoke, precomputed `match_keys` (from the alias table) and `guidance`.
- Transactional **outbox**, ordered per customer, retries with backoff, delivery log with SIEM event ids.
- **Weekly snapshot** and time-based transitions (expiry pushed when it happens); tombstone retention.
- **Read-back verification** per snapshot.
- **Per-customer enable/disable** and gated provisioning from the UI; master send switch per tenant.

**Exit:** on the local Elastic stack a customer round-trips (curate → event → indexed → verified); against Sekoia, the
same flow runs in an approved test customer after sign-off.

## Phase 5 — Machine Derived
**Goal:** MasterBlaster 1.x's fact store, rebuilt on the shared spine and SIEM-agnostic.

- Telemetry through `TelemetrySource` (Sekoia search jobs; Elastic ES|QL/`search_after`) into canonical events.
- Fact tables per customer (host↔account logons, processes, listeners, sign-ins, MFA, platforms, locations), upserts with
  `first_seen`/`last_seen`/counts, watermarks per tenant/customer/stream.
- Derivation: asset role, exposure, privileged flags; person linking on the alias/person model.
- **BloodHound** (CE / Enterprise) as the direct per-customer source; snapshot storage for diffs (a Microsoft Graph source
  was built here and removed on 2026-11-22 as redundant).
- Demo/synthetic telemetry generators for the local Elastic stack.

**Exit:** observed + potential access for a customer is built from the local Elastic demo data and (read-only) from a
Sekoia test customer; results match MasterBlaster 1.x on the same input.

## Phase 6 — Correlate
**Goal:** Business Context changes the blast radius ([POSTURE_CHANGES.md](POSTURE_CHANGES.md)).

- Impact components (criticality, identity type, sensitivity); expected/unexpected edges with reasons from rules
  and time-bound context; scanner/service exclusion; known addresses.
- Composite events: `identity_profile` and `asset_profile`, the blast radius carried inside them (`blast.*`); push only when changed.
- **Posture changes** from BloodHound snapshot diffs with completeness/freshness guardrails and batching;
  `expected`, `impact`, `severity_hint`.
- Starter **SIEM detection rules** rendered for Sekoia and Elastic (`apply` gated).

**Exit:** on the local stack, curated rules flip edges between expected/unexpected; a simulated BloodHound change
produces one `posture_change` event with the right `severity_hint`, and the rendered Elastic rule alerts on it.

## Phase 7 — AI agents and pilot
**Goal:** the SIEM's AI agent uses MasterBlaster context in real investigations.

- Agent guidance per SIEM: Sekoia Roy instructions + runbook blocks; Elastic AI Assistant knowledge-base entries
  (render always; apply gated).
- Pilot in one approved customer per SIEM: verify agent traces show MasterBlaster searches and verdicts cite guidance.
- Rollout plan in batches of customers; partner onboarding guide.

**Exit:** documented pilot results; rollout checklist approved.

## Phase 8 — Production readiness
- SSO/OIDC for SOC and partner users; MFA; session hardening.
- Backups and restore drills (Postgres, secrets), encryption-key rotation procedure.
- Observability: worker liveness, metrics, delivery/verification dashboards, alerting on stuck outboxes.
- Rate limiting and per-tenant quotas; load test with ~230 customers.
- Deployment packaging and upgrade path (migrations), runbooks for operators.
- Security review / penetration test; data-retention policy.
- Retire the legacy context tool after a parallel-run period.

## Cross-cutting (every phase)
- Tests first where correctness matters (normalisation, isolation, gating); CI green before moving on.
- Row-level security on every scoped table; `session_for()` for every request.
- Secrets never in code, logs, audit or commits; pre-push scan must pass.
- Docs updated with each phase; this table kept current.
