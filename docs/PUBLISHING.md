# Publishing (Phase 4)

How curated Business Context reaches each customer's SIEM. One-way: MasterBlaster pushes; the SIEM never calls back.

## When a customer sends
All four must hold (the publishing page lists whichever is missing):
1. **Platform writes** on for the tenant (`tenant.allow_writes`): the code-level gate every connector write
   checks. Off by default.
2. **Sending** on for the tenant (`tenant.send_enabled`): the master send switch. Off by default.
3. **Publishing** on for the customer (`customer.enabled`).
4. A **destination** provisioned for the customer (`customer_destination`: SIEM references + encrypted delivery key).

Both tenant switches are in *Operations → Tenants*; while either allows platform writes, the top bar shows *Live
writes on*. Publishing per customer is the *Enable* / *Disable* button in *Operations → Pipeline*. Each customer's
page is *Publishing & sources* (left menu, or the customer's name in the Pipeline). Turning platform writes on for a real SIEM, provisioning, and sending to it are platform writes: they need
explicit approval every time (see the ROADMAP's platform access rules).

## What is sent
One event per publishable record, full state each time (no partial updates):

| Record | `masterblaster.context.type` | When |
|---|---|---|
| labelled host / identity / application | `host` / `identity` / `application` | while labelled |
| expected-access rule | `access_rule` | until deleted; expired rules for 30 more days |
| time-bound context | `context` (subtype = kind) | closed/expired items for 30 more days |
| known address | `known_address` | while it exists |
| per-customer summary | `digest` | always |
| end of a snapshot | `snapshot_marker` | each snapshot |
| posture change (BloodHound diff or audit log) | `posture_change` (subtype = change kind) | once, when first detected (last 30 days); never revoked or re-sent |

Every event has `record_id`, a monotonic `version` (newest wins), a precomputed `state`/`is_active`, `match_keys`
(every lowercase alias: FQDN, short hostname, IPs, UPN, `DOMAIN\user`, SID, process names, case ids, countries) for
exact matching from alert fields, plain-language `guidance` for analysts and the SIEM's AI agent, and only the ECS
lookup fields `related.hosts`, `related.user`, `related.ip` plus `organization.name` / `organization.id`. Events never
carry detection fields (`host.*`, `user.*`, `process.*`), so SIEM rules do not alert on MasterBlaster's own events. Field names come from
`schema/fields.yml`; a test fails if an event carries an undeclared field. Preview the exact events on the
customer's publishing page (nothing is queued by a preview).

## How (worker, scheduled)
Each sendable customer has a **publish job** in the scheduler ([SCHEDULER.md](SCHEDULER.md)); nothing polls. It
runs when something can have changed what the customer publishes:

| Trigger | How |
|---|---|
| Context collected | its collection or BloodHound pull read something: the job moves the publish job to now |
| Edited | a user changed something for it (labels, rules, context, approvals, settings): a trigger on the audit log moves the publish job to now and wakes the worker |
| Time-bound context | the next rule or context item starting or ending: computed as the job's next run |
| Snapshot due | first send, then every `MB_SNAPSHOT_DAYS` (7): computed |
| Outbox retry / read-back | the next delivery retry or a snapshot awaiting verification: computed |
| Safety net | one context interval (windows ageing out): computed |

A run reconciles, delivers what the outbox holds and verifies a delivered snapshot; its outcome, next run and any
error show on *Operations → Schedule*, where *Run now* runs it at once. A failed run retries with back-off. *Send a
full snapshot now* on the publishing page queues a snapshot for the worker; the tests call the engine directly
(`run_once`, every sendable customer).

- **Reconcile**: compare the customer's current records with `published_record` (fingerprint per record). New or
  changed records → `delta`; records that disappeared → `revoke` (the last event, with `state: revoked`); time-based
  transitions (a window starts or ends) change the state, so they go out when they happen, without anyone editing.
  Written to the **outbox** in the same transaction.
- **Snapshot**: the first send, then every `MB_SNAPSHOT_DAYS` (7), or on demand: every record, plus tombstones of
  the last 30 days, then a marker; `snapshot_id` / `snapshot_seq` / `snapshot_total` on each event.
- **Deliver**: per customer, strictly in outbox order, batches of 200 through the connector. A failure blocks that
  customer's queue and retries with exponential backoff (30 s doubling, max 1 h); the error is shown on the page.
  At-least-once: a crash between sending and recording can resend a batch; versions make duplicates harmless.
- **Verify**: `MB_VERIFY_DELAY_SECONDS` (120) after a snapshot is fully delivered, count its events in the SIEM
  (`connector.count`). `ok` when all are there; `missing` / `error` if still short after
  `MB_VERIFY_GIVE_UP_MINUTES` (30).
- **Retention**: delivered outbox rows (the delivery log, with SIEM event ids) are kept `MB_OUTBOX_RETENTION_DAYS`
  (30).

## API
`PATCH /api/v1/admin/tenants/{id}` (`allow_writes`, `send_enabled`), and under
`/api/v1/admin/customers/{id}/publishing`: `GET` status, `GET plan` (read-only), `POST provision` (platform write),
`POST snapshot`, `GET preview`. SOC admins only.

## Verified
- Fake connector: snapshot, deltas, revokes, expiry, weekly snapshot with tombstones, backoff and ordering, switches
  and gates, partner isolation of the outbox (`tests/test_publish.py`).
- **Local Elastic, live**: provision → curate → events indexed in `logs-masterblaster.context-<customer>` → snapshot
  verified `ok` → searchable by `match_keys` (`test_live_elastic_round_trip`).
- **Sekoia: not yet.** Needs your sign-off for a test customer (format update with the 19 v2 fields, platform
  writes on for that connection, then sending).

## Phase 6 additions
- `asset_profile` and `identity_profile` records (machine-derived facts + business context + the judged blast
  radius, docs/CORRELATE.md). They carry no event counts or timestamps, so they are re-sent only when what they say
  changes. Schema version 3 adds their `observed.*` and `blast.*` fields.
- Schema version 4 (2026-11-22): `masterblaster.context.scope_id` is renamed `masterblaster.context.customer_id`
  (same value: MasterBlaster's customer id). Events sent before carry the old name.
