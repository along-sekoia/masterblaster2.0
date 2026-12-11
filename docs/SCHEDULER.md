# Scheduler

The worker runs each job **when it is due**. It does not poll: it sleeps until the next job's time and is woken by
the database when something moves a job. Replaced the 30-second worker tick on 2026-11-23.

Code: `masterblaster/scheduler/` (`service.py` the scheduler and the jobs, `checkpoint.py` resume, `models.py` the
tables; migrations 0017 the schedule, checkpoints and triggers, 0018 configuration triggers on configuration columns
only, 0019 run history). Worker entry point: `masterblaster/worker.py`.

## Jobs

One row per job in `scheduled_job`, kept in line with the configuration automatically:

| Job | One per | Runs | Next run when it finishes |
|---|---|---|---|
| `collect:<customer>` | customer with collection on | the customer's telemetry streams and SIEM alerts (machine/collect.py) | now if a stream has work left (backlog, time slice ended); 15 min after a stream failed; otherwise each stream's last run + the context interval (`context_interval_hours`, 6) |
| `directory:<source>` | enabled directory source (BloodHound) | one pull: posture snapshot, changes | one context interval later |
| `publish:<customer>` | sendable customer (writes + sending on, destination provisioned) | reconcile, deliver, verify (publish/engine.py) | the earliest of: the next outbox retry, a snapshot awaiting read-back, the next time-bound rule / context item starting or ending, the weekly snapshot, one context interval (safety net) |

A collection or a directory pull that read something moves the customer's publish job to now: the net-new context is
sent as soon as it is collected.

## What wakes the worker

Postgres notifications on channel `mb_jobs` (the worker `LISTEN`s on a dedicated connection):

| Event | How |
|---|---|
| A job's next run is set or moved | trigger on `scheduled_job` (`next_run_at`) |
| A user edits something (labels, rules, context, approvals, settings) | trigger on `audit_log` rows with a user: the customer's publish job moves to now (a tenant-wide edit moves every publish job) |
| Configuration changes: a tenant, customer, directory source or destination added or removed, or an update of a column that decides which jobs exist or how often they run (tenant `settings` / `allow_writes` / `send_enabled`, customer `enabled` / `collect_enabled` / `tenant_id`, source `enabled` / `settings` / `customer_id`, destination `reference`) | trigger: the worker re-syncs its jobs (adds, removes); collect jobs re-check their streams (an interval may have changed). A pull writing its own run status does not |
| "Run now" (Operations → Schedule, `POST /api/v1/admin/jobs/{job_key}/run`), a re-collection | the job's next run is set to now |

Between events the worker sleeps until the earliest next run. If the notification connection drops it re-checks
every minute until it reconnects; with it up, a one-hour safety re-check is the only timer.

## Error handling and fail-over

- **Leases.** A worker claims a due job (`FOR UPDATE SKIP LOCKED`) with a lease (`MB_JOB_LEASE_SECONDS`, 120) that it
  renews while the job runs. Several workers never run the same job. If a worker stops (crash, restart, host lost)
  its lease runs out and another worker, or the same one restarted, claims the job: it **resumes** (counted in
  `resumed`). On a clean shutdown running jobs are handed back at once.
- **Resume.** While a job runs, everything it has read but not yet committed is saved in `job_checkpoint`; a resumed
  run takes it back instead of asking again:
  - every SOL query: its run id as soon as it starts, then its rows page by page. A query that stopped on page 3
    continues on page 4 of the same run (or runs again if the SIEM no longer has it). Finished queries of the window
    are not asked again;
  - each collection window's planned end, so the resumed window asks exactly the same queries;
  - each page of the SIEM's alert list;
  - each BloodHound API answer of a pull;
  - the raw search path resumes by its own cursor (search job and page, saved after every page).

  A checkpoint is cleared when its results are committed (a window's facts with its watermark, a snapshot), and any
  older than 7 days is purged.
- **Retries.** A failed job retries with back-off: 1, 2, 4, 8 minutes, then every 15 minutes, never giving up; its
  last error and the number of consecutive failures stay visible. A failing *stream* is recorded on its watermark and
  retried 15 minutes later on its own; the job shows its error. Before that, transient errors are retried inline:
  SIEM reads and SOL queries (429, 5xx, network errors and timeouts: 4 attempts, back-off 2, 4, 8 s, `Retry-After`
  honoured), BloodHound calls (the same attempts and back-off; `Retry-After` is not read). Platform writes are never retried blindly (only a 429, once).
- **Time slices.** A collection run starts no new window after `MB_JOB_SLICE_SECONDS` (300) and re-queues itself
  behind the jobs already due, so one long backfill never holds the others. A run that hangs is stopped after
  `MB_JOB_TIMEOUT_SECONDS` (3,600) and retried.
- **Concurrency and isolation.** A worker runs up to `MB_WORKER_CONCURRENCY` (4) jobs at a time. With
  `MB_WORKER_TENANT=<tenant id>` it claims only that tenant's jobs: run one worker per tenant to keep a slow or failing
  tenant away from the others.

## Seeing it

*Operations* → **Schedule** (all tenants): each job, its next run, status (running, failing with the number of
failures, warnings), last success, last outcome and error, and **Run now**. REST: `GET /api/v1/admin/jobs`
(`?tenant_id=`), `POST /api/v1/admin/jobs/{job_key}/run`. SOC admins only.

## Verified

`tests/test_scheduler.py`:
- a collection that dies on a page of a SOL query resumes on the next run at that page of the same run; finished
  queries are not asked again; the facts equal an uninterrupted collection; no checkpoint is left;
- failures back off (1, 2, 4 minutes); a stopped worker's job is taken over after its lease and resumes; the old
  owner's late result is ignored;
- a publish job runs first, then sleeps until the next time-bound event; a user edit moves it to now and notifies
  the worker;
- a BloodHound pull that fails half-way asks only for the rest on its retry;
- the loop runs what is due, sleeps, and wakes on "Run now" from elsewhere.

## Efficiency (2026-11-23)

Collection asks the SIEM as little as it can, with the same facts as before (`tests/test_batching.py`; live check
in the ROADMAP):

| Change | What it saves |
|---|---|
| **Batched customers.** A tenant's due collect jobs are claimed and run together (one slot, up to `MB_COLLECT_BATCH`, 50). In each native stream, the customers at the same position read each window with **one SOL query per spec for all of them** (`community_uuids`: the batch; grouped by `sekoiaio.customer.community_uuid`), split back per customer. Each customer keeps its own watermark, facts, checkpoints, errors and next run. Windows end on a 15-minute grid, so caught-up customers stay lined up. A spec with no room for the customer field (16 group-by fields) runs per customer. | the query count stops growing with the number of customers |
| **Presence from one count.** Each mapping names the intake dialect(s) its source arrives as (`dialects:`); one count per window grouped by dialect tells which sources a customer (or a whole batch) sends. A generic source (`fallback`) is present whenever the customer has events; a source without dialects, or events without one, falls back to its own count. | one presence query per window instead of one per source |
| **Completeness counts only near the cap.** SOL stops at 10,000 rows without saying so; now that no query uses `extend`, that is the only truncation. A result with fewer than 90 % of the cap is accepted; a fuller one is checked against a count and split if short. `MB_SOL_VERIFY=always` restores a count after every query. Verified on live data before the switch: 60 grouped queries over 3 days, none near the cap, all equal to their counts except the still-filling current window. | roughly half the queries |
| **Adaptive polling.** A SOL run is first checked after 0.25 s, then the wait doubles up to 2 s. | waiting time on short queries |
| **Parallel queries.** The queries of one stream window run 3 at a time (`MB_SOL_PARALLEL`), each with the job's checkpoint store. | wall time per customer |
| **Adaptive windows.** A stream's window doubles after a window whose answers stayed small and halves after one that had to be split (1 hour to 7 days), stored per stream. A quiet customer's first backfill takes a few large windows. | queries per backfill |
| **Adaptive interval.** A stream that found nothing in its last run waits 2x its interval, after two such runs 4x (at most 24 h); the first event resets it. `MB_ADAPTIVE_INTERVAL=off` keeps the plain interval. | reads of streams a customer does not send |
| **Grouped Entra memberships.** Entra's membership changes have single-valued fields, so the SIEM groups them (member x group x change, with counts) instead of listing every event (`collect: summary` on that mapping record). Office 365's stay event by event (their changed properties are lists). | most of a busy day's directory read |
| **Bulk writes and a sized thread pool.** Alerts, their links and resolved assets are written in chunks; the worker's thread pool is sized to its jobs (`MB_WORKER_CONCURRENCY` x 24) instead of Python's CPU-based default. | database round trips; an explicit ceiling |

## Measuring

Every finished run is recorded in `job_run` (30 days): duration, outcome and what it did; for collection the
records per stream, the batch size and the SOL counters (`sol_runs`, `pages`, `rows`, `polls`, `splits`,
`presence`, `verify_counts`). REST: `GET /api/v1/admin/jobs/{job_key}/runs`; the Schedule shows the last run's
events and SIEM queries.
