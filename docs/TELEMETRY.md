# Machine Derived: telemetry and facts (Phase 5)

MasterBlaster 1.x's fact store (`along-sekoia/MasterBlaster` @ `568a6d1`), rebuilt on the 2.0 spine: facts, not events.
Every fact is an idempotent upsert keyed on a tuple, with `first_seen` (never moved), `last_seen`, a count and a fidelity
tier. No raw event is stored.

## Pipeline
```
SIEM ──connector.fetch(customer, stream, cursor)──> canonical RECORDS ──1.x translators──> NormalizedBatch
     ──1.x fold rules──> fact upserts (+ hosts / identities through the alias table) ──1.x derive──> role, exposure,
       importance components, prose summary
```
- **Reads only.** Collection never writes to the SIEM. It runs for customers with **telemetry collection** on
  (*Operations → Pipeline*), as each customer's scheduled collect job ([SCHEDULER.md](SCHEDULER.md)).
- **Watermarks** per customer and stream (`telemetry_watermark`): the cursor advances in the same transaction as the
  facts it produced, so a crash re-reads at most one page and never double-counts. Errors are recorded per stream and
  retried 15 minutes later; one failing stream or customer never stops the others.
- **Ported unchanged from 1.x** (with 1.x's own unit tests in `tests/machine_v1`): event shapes
  (`machine/canonical.py`), normalization (`machine/normalize.py`: path collapsing, UA family/major, RFC1918, ephemeral
  ports, fidelity), record translators (`machine/telemetry.py`), privileged roles, role/exposure rules and summaries
  (`machine/derive.py`).
- **New in 2.0:** facts carry their customer (row-level security), hosts and identities are the shared entities, a host's
  EDR agent id is an alias type (`sensor_id`), and connectors are swappable.

## Query catalog: one logical question, one translator per SIEM
Every data request is a **logical query** (`connectors/catalog.py`), answered by each connector in its own language.
The collector never builds SIEM syntax; it asks the decision tree:

```
for each stream:  native summary (connector answers every logical query of the stream)  ->  raw events (fetch)
                  ->  unavailable (reported per stream, never silently empty)
```

| Logical query | Stream | Answer |
|---|---|---|
| `SIGNIN_SUMMARY` | `sign_in` | one record per distinct sign-in shape, with `count` and `first_seen` (`timestamp` = last seen) |
| `LOGON_SUMMARY` | `authentication` | host log-ons (Windows, Defender, any EDR); Office 365 sign-ins become sign-in records |
| `PROCESS_SUMMARY` | `process_start` | processes; network accesses an EDR embeds in them (CrowdStrike) |
| `NETWORK_SUMMARY` | `network_connection` | connections that carry a local port |
| `RISK_SUMMARY` | `sign_in` | identity-protection detections (Entra ID Protection `UserRiskEvents`): identity × risk type × level × state |
| `DIRECTORY_CHANGES` | `directory_change` | group membership, application consent and account changes, read event by event (below) |

**Every source is normalized first** (2.0). Identity records (sign-ins, authentication methods, risk, directory
changes: [IDENTITY_SCHEMA.md](IDENTITY_SCHEMA.md)) and host records (processes, network connections, log-ons:
[HOST_SCHEMA.md](HOST_SCHEMA.md), since 2026-11-22) follow one vendor-neutral schema (`masterblaster/schema/`).
Each source fills it through a mapping file (`masterblaster/normalization/sources/*.yml`: Entra ID, Office 365, generic
ECS endpoint events and CrowdStrike Falcon verified; Okta, Google Workspace and Duo drafted from Sekoia's parser
definitions), and **every** Sekoia query, SOL and search terms alike, is generated from those files: the Sekoia
connector names no vendor field. A source absent from a window costs one count query. Adding an identity provider
or an EDR is one file: [ADDING_A_SOURCE.md](ADDING_A_SOURCE.md).

**Directory changes** (`directory_change` stream, `DIRECTORY_CHANGES`). Change-log records (group membership, app
consent, account changes) from Entra's audit log (`AuditLogs`) and the Office 365 audit log (record type 8) are read
event by event, not grouped (their details sit in list fields such as Office 365 `modified_properties` or Entra
`action.properties`), still checked against the SIEM's count of the window. Membership changes fold into
`identity_group_change` (identity × group: added / removed counts, last change and actor); consents into `oauth_grant`
in the grants table (`oauth_grant`); account changes into `identity_account_change` (identity × change: count,
property NAMES, newest reported enabled state, actor; values are not kept). On Sekoia this stream is native; it
backfills `telemetry_backfill_days` on first run (a pilot day of 57,070 changes reads in ~7 min).
Completeness counts group by `sekoiaio.intake.dialect`: grouping by a list field (`event.category`) counts an event
once per value. SOL `select` returns a one-item list flattened into `<field>.<key>` scalars (more items stay a list);
the mapping functions read both shapes.

**Identity risk** (2.0). Risk detections fold into `identity_risk` (identity × risk type): counts add, and level,
state, detail, last IP and country follow the newest detection. They show on the identity page ("Identity protection
risk"). Profiles sent to the SIEM carry open risk (state `atRisk` / `confirmedCompromised`, detected in the profile
window) in existing fields, so the destination parser needs no change: `impact` gains `identity_risk:<highest
level>` and `identity_risk_type:<type>` (a new level or type re-sends the profile), and `guidance` says it in words.
A dedicated `observed.risk` field would need a parser update on the SIEM (a gated write). Note: a logical query added
to a stream that is already collecting starts from that stream's position; earlier events come back with a
re-collection (below).

**Alerts** (2.0, `machine/alert_links.py`). The SIEM's alerts are part of collection, on the same context loop (one
more pipe, watermark `alert`, run after the telemetry pipes so the entities they name exist): per window, the alerts
created or updated in it, status changes included (Sekoia: `GET /v1/sic/alerts` by `updated_at`, paged). Each alert
names SIEM assets; each asset is resolved once (Sekoia: `GET /v2/asset-management/assets/{id}`) to a MasterBlaster
host (host name, else EDR agent id) or identity (any known identifier, else a unique email / UPN whose local part is
the name, else a unique display name); unknown assets are kept, unlinked, and retried locally on later runs. Stored
in `siem_alert`, `siem_alert_asset`, `siem_alert_link`. Alerts and assets are canonical records
([ALERT_SCHEMA.md](ALERT_SCHEMA.md): `alert`, `alert_asset`), built from the SIEM's API objects by a mapping file
(`masterblaster/normalization/sources/siem_alerts.yml`, one block per SIEM); the SIEM's statuses become `state` open / closed there, so nothing
here reads a SIEM's field or label. Open alerts (`state: open`: Sekoia's Pending, Acknowledged, Ongoing) count in blast
radius: a profile's `impact` gains `alerts:open` (on the entity), `alerts:open_high` (urgency >= 75) and
`alerts:open_in_reach` (on a host it reaches / an account that logs on to it), and `guidance` names them. Entity
pages list linked alerts; the alert view uses the stored assets, asking the SIEM only for an alert not collected yet.
(Sekoia's SOL does not expose the events' `alert_short_ids`, so alerts are linked through their assets.)

**Re-collection** (`machine/recollect.py`; Operations → Pipeline → "Re-collect" with a days field, or
`POST /api/v1/admin/customers/{id}/recollect`). Clears the customer's collected context (every telemetry fact, directory
changes, grants, alerts) and sets every stream back N days (1–90); the context loop reads it again from the next tick
(streams stay due until caught up). Per customer, all streams at once: streams share tables, and counters add, so a
partial re-read would double-count. BloodHound posture and anything already published are untouched; audit-log alerts
are not raised twice for the same event.

**Watermark notes.** A window the SIEM could not return completely is recorded in `telemetry_watermark.last_note`;
`last_error` is kept for failures, which retry after 15 minutes.

**Contract.** A native answer must fold to exactly the facts the raw events give (`tests/test_summaries.py`:
native == fold(raw) for every stream, plus a database run through both paths comparing every fact table). A new SIEM
adds a translator and passes the same tests; until then its streams take the raw path.

**Sekoia translator** (`connectors/sekoia/summaries.py`): one SOL query per shape through the notebooks query API
(`POST /v1/notebooks/queries/runs`, then poll and page), grouped by exactly the fields the mapping reads, so a day of
~500,000 sign-ins is ~700 rows. SOL limits found on live data and handled:
- results stop silently at **10,000 rows**, and some shapes (`extend`) aggregate only the first 10,000 events: no
  `extend` is used; an answer near the cap (90 %) is **checked against a count of the same window** (every answer
  with `MB_SOL_VERIFY=always`) and a short or capped one is split in half (down to one second) until it fits,
  otherwise the stream records an "incomplete" note. Since 2026-11-23 only near-cap answers are counted (verified
  first: no truncation below the cap on live data); presence is one dialect count per window; a tenant's customers
  share their queries ([SCHEDULER.md](SCHEDULER.md), "Efficiency");
- at most **16 group-by fields**: wide shapes are split into branches (Office 365, CrowdStrike process vs access);
- `user.id` can be unique per event, so sign-ins group by `user.email` (email-less identities by `user.id`);
- grouped list fields stay lists (CrowdStrike network accesses expand to one record per access);
- a plain `count()` that matches nothing takes 30–40 s to answer, so the check counts grouped by one field (~1.3 s).

**Collector** (`machine/collect.py`): native streams move a time watermark in windows that start at one day and adapt
per stream (doubled after a window under 2,000 rows, halved after one that had to be split; 1 hour to 7 days), ending
on a 15-minute grid, at most 10 windows per stream per run (then the job re-queues), up to `now - 2 min` (events reach Sekoia ~3 s after their timestamp), facts and watermark in one transaction. Switching
between native and raw neither re-reads nor skips (`cursor_time`). Only meaning changes are published (see
PUBLISHING.md).

**The context loop** (2026-11-22; scheduled 2026-11-23, [SCHEDULER.md](SCHEDULER.md)). Context (telemetry, alerts,
and BloodHound posture) is loaded on its own schedule, not continuously: each customer has a collect job that reads
its streams every **`context_interval_hours`** (tenant setting, default **6**), covering everything since the last
read. While a stream has a backlog (first backfill, long outage) the job re-queues at once, in time slices so other
customers are not held; a failed stream retries 15 minutes later. BloodHound pulls are their own job on the same
interval. The worker sleeps until the next job is due; nothing polls. A collection that read something moves the
customer's publish job to now, so only net-new records are sent right after (PUBLISHING.md, "How"). A collection
that stops part-way resumes from its checkpoints (each SOL query's run and pages read) instead of starting over.

Verified live (pilot customer, 2026-11-21): per query per day, grouped totals equal Sekoia's own counts (e.g. 516,037
sign-ins, 160,412 Office 365 log-ons); a full week collected natively gives 3,365,181 sign-in observations = 2,566,375
Entra + 798,806 Office 365 events, and 82 processes = 84 events less 2 CrowdStrike configuration events with no
process.

**Timing** (measured 2026-11-22). Each stream runs in its own pipe: the five streams (since then, `directory_change`
included) query the SIEM concurrently, and only their database writes take turns (streams share hosts and
identities); the alert pipe runs after them (4 customers at a time). Measured with streams one after
another, a cycle took ~5 min (most of it the sign-in snapshot's per-identity lookups, since removed) and a one-week backfill
~25 min. With pipes, the first cycle after a restart, including 12 minutes of backlog, finished all four streams in
27 s. These figures come from a quiet period (the pilot customer's generator had stopped); timing under steady
live load is still to be measured.

## Canonical streams and records
Connectors return 1.x's intermediate record shapes (the internal names of the schema's records); on Sekoia, vendor
parsing is the mapping files, nothing else.

| Stream | Record `type` | Fields |
|---|---|---|
| `process_start` | `process` | host_id (agent id), hostname, os, image_path, parent_path, command_line, user, hash, timestamp |
| `network_connection` | `netconn` | host_id, hostname, local_addr/port, remote_addr/port, direction, owning_process, timestamp |
| `authentication` | `auth` | account, dest_host_id, dest_hostname, source_host_id (agent id, workstation name or IP), logon_type, result, timestamp |
| `sign_in` | `signin` | identity_alias (+ type), platform, stream, asn (+ type), country, user_agent, app, device (per-sign-in MFA, conditional access and protocol stay in the SIEM) |
| `directory_change` | `role`, `oauth_grant` | on Sekoia: the audit-log records (IDENTITY_SCHEMA.md: group membership, app consent, account changes); role / grant records remain for connectors that report them |

## Elastic
`fetch` searches `telemetry_index` (default `logs-*`), filtered by the customer field (`customer_field`, default
`organization.id`), oldest first, with a cursor of the last `@timestamp` plus the ids already returned at it.
It reads the shapes of Elastic's own integrations:
- Elastic Defend / Windows: `event.category` process/network/authentication, `host.*`, `process.*`, `source.*` /
  `destination.*`, `network.direction`, `user.name` + `user.domain`, `winlog.event_data.LogonType` or
  `winlog.logon.type`, `source.domain` (workstation), `event.outcome`.
- Azure integration: `event.dataset: azure.signinlogs`, `azure.signinlogs.category` (interactive / non-interactive /
  service principal / managed identity) and `.properties.*`, `source.ip`, `source.as.number`, `source.geo.*`,
  `user_agent.original`.
- Facts ECS has no field for come from an optional `masterblaster.telemetry.*` extension (MFA freshness and strength,
  ASN type, the agent id of a logon's source).

**Demo data:** `python -m masterblaster.cli demo-telemetry --tenant "<Elastic connection>" --customer <customer id>` indexes
1.x's sample telemetry (fictional `corp.local`) as integration-shaped ECS into `logs-<dataset>-mbdemo` data streams.
It is a platform write, so it needs platform writes on for that connection: use it on a test stack only.

## Sekoia
`fetch` runs **event search jobs** (reads) per customer (Sekoia: its community, `community_uuids = [the customer]`), hidden from
the search history. Search terms and records come from the mapping files (each source's `raw_terms`); the endpoint
files restate 1.x's `sekoia_common.py`, built from real events: flat dotted keys, intakes dispatched on the fields
present, not `event.category` alone. A source with terms of its own reads only its own jobs' events, so an event two
jobs return (a CrowdStrike event tagged `process`) is counted once.

| Stream | Queries (one job each) | Shapes handled |
|---|---|---|
| `process_start` | `event.category:"process"` (ecs_endpoint), `sekoiaio.intake.dialect:"crowdstrike falcon"` (crowdstrike_falcon) | Defender XDR and any ECS EDR; CrowdStrike detections and category-less "Vertex" events (process + embedded network access) |
| `network_connection` | `event.category:"network"` (ecs_endpoint) | ECS source/destination |
| `authentication` | `event.dataset:"device_logon_events"`, `event.category:"authentication" AND NOT …` (ecs_endpoint) | Windows 4624/4625 (numeric LogonType), Defender DeviceLogonEvents (friendly-name LogonType); Office 365 audit sign-ins become sign-in records (office365) |
| `sign_in` | `azuread.category:"<SignInLogs / NonInteractive… / ServicePrincipal… / ManagedIdentity…>"` and each identity source's own terms | dedicated Entra intake: identity, country, client, application, device (MFA details stay in the SIEM) |

Better than 1.x: each job is **paged by offset** (1.x read at most 1,000 events per job and silently dropped the rest
on busy tenants), and a window whose job exceeds `max_job_events` (1,000: Sekoia pages only the first 1,000 results
of a job) is **halved** until it fits. This raw path is the fallback; Sekoia streams normally take the native SOL
path above. A customer's next round starts at most every context interval (`context_interval_hours`, 6); the
raw path reads at most 20 pages of 1,000 per stream per run; the first round reads `telemetry_backfill_days` (7) back. Search jobs return events in no
guaranteed order, so `first_seen` takes the earliest value on conflict (it still never moves later).

Verified: `tests/test_sekoia_telemetry.py` proves the records give exactly 1.x's events for every shape (1.x's mapper
is kept as a test-only reference) and exercises paging, window halving, rounds and the read-only call pattern;
`tests/test_sekoia_live.py::test_telemetry_reads` reads all four streams from an approved test customer (24 h).

## Hosts, people and applications (2.0 additions)
1.x linked a host to an account only from logon events. 2.0 also links them from:
- **Entra sign-ins from a named device** (`host.name` on the sign-in) and
- **processes run by a user** (Defender `user.domain` + `user.name`; SYSTEM, service and machine accounts skipped).
These links carry no logon type ("how" unknown). The Windows form (`CORP\jdoe`) and the Entra form
(`jdoe@corp.example`) of one person land on one identity when exactly one identity has the other form with the same
user part (ambiguous names stay apart). A host first known by name (an Entra device) adopts the EDR agent id when
the EDR reports it. People get the identity provider's real name (`user.full_name`), never replacing a curated one.
Every process image becomes an application entry (by executable name), so it can be labelled approved / prohibited.

Sekoia reads Windows logons (`device_logon_events`) before the broad authentication term, which also matches
millions of Office 365 log-ins and used to starve it. The 1.x mapping is unchanged: the additions are optional
canonical fields, and the parity test compares everything else.

## Reading the facts
- Entity pages show **Observed (machine-derived)** under the business labels.
- REST: `GET /api/v1/entities/{host|identity}/{id}/observed?window=30` (context) and
  `GET /api/v1/blast/{host|identity}/{id}?window=90` (blast radius). Partner users get only their own customers.
- Answers always say `observed access, Nd window`. Observed access is not entitled access: potential access
  (BloodHound) arrives in Phase 5c. Sekoia and Elastic are both telemetry sources (below).

## Verified (same input as 1.x, same facts)
`tests/test_machine.py` feeds 1.x's sample telemetry through the collector, once through the fake connector (many
small pages) and once **live through local Elastic** (indexed as integration-shaped ECS, read back by the connector).
Both times the stored facts equal a fold of the same input under 1.x's rules: processes, listeners, host↔account
pairs with logon-type bits and counts, source edges, platforms, ASNs, user agents, MFA methods and latest sign-in.
Re-running collection reads nothing new and changes nothing.

## Known limitations (from 1.x, still true)
Observed ≠ entitled access; observed applications ≠ installed software; a 7-day window misses monthly rhythms;
user agents are spoofable; EDR authentication telemetry is partial; a host needs about 14 days before its baseline
means much. Telemetry must arrive oldest-first per stream (SIEM searches do): `first_seen` never moves back.
