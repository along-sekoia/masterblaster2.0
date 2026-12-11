# MasterBlaster 2.0 — Machine Derived + Business Context

Draft v3, 2026-11-18. Sources: `along-sekoia/MasterBlaster` @ `568a6d1` and the legacy context tool (pinned at `83acc0c`).

## Decisions so far (2026-11-18)
- **Repository:** MasterBlaster 2.0 is built in a **new repo**. The legacy context tool's code is preserved in its
  own private repository.
- **SIEM-agnostic:** every SIEM interaction goes through a swappable **connector**. **Sekoia and Elastic are both
  supported** and Elastic is the second test target. See [CONNECTORS.md](CONNECTORS.md).
- **Tenancy:** **multi-tenant** from the start: several tenants (*tenants*), each with many customer
  partitions (*customers* — a Sekoia community, an Elastic space or customer data stream).
- **Curation:** **MSP partners curate their own customers' business context**; partner users only see their partner's
  customers.
- **Business vocabulary:** the recommended vocabulary is approved as the starting point — see
  [BUSINESS_VOCABULARY.md](BUSINESS_VOCABULARY.md).
- **BloodHound:** a **direct, per-customer source** (CE or Enterprise API), not ingested through the SIEM. Snapshots are
  diffed into **`posture_change`** events, judged against Business Context, and pushed to the SIEM, where **native
  rules raise alerts** on precomputed fields (`expected`, `severity_hint`). MasterBlaster itself never alerts. See
  [POSTURE_CHANGES.md](POSTURE_CHANGES.md).
- **Secrets and database:** decided in Phase 0 — see the end of this document and [DEVELOPMENT.md](DEVELOPMENT.md).

## Why: know the blast radius before the incident, without the per-alert bill
The key question about any account or host is: *if it is compromised, what else falls, and does it matter?* Most
teams only ask it after something has gone wrong. Answered continuously instead, for every account and host, it
becomes a picture of exposure **before** any incident: which accounts would do the most damage, which access nobody
has explained, which admin rights just appeared. The SOC and the MSP partners can fix those while it is still cheap,
and every fix improves the answer the SOC gets at the next alert.

It also changes what an alert costs. Working the answer out when the alert fires means an AI agent or SOAR
playbook fanning out: log-on history, group memberships, BloodHound paths, asset lookups, ownership, announced
changes. Every alert pays for the same lookups again: LLM tokens, SIEM search quota, SOAR API limits and analyst
time. An alert storm multiplies the bill exactly when the platform is busiest. And without business context, the
answer is still wrong.

So MasterBlaster does the work **ahead of time, once per customer, continuously**, and pushes the result into the SIEM
as precomputed records. At alert time, the analyst, agent or playbook does one plain search by entity name
(`match_keys`) and reads a judged answer (`expected`, `severity_hint`, plain-language `guidance`). Nothing calls
MasterBlaster back. Its own SIEM reads stay cheap too: grouped summaries instead of event downloads, one query per
time window for all of a tenant's customers, and only changed records are sent.

## The idea
To be right, the precomputed answer needs two kinds of context, one product with two sides of the same coin:

| | **Machine Derived** (MasterBlaster today) | **Business Context** (legacy context tool today) |
|---|---|---|
| Question it answers | *What can this account / host reach, and what does it normally do?* | *What does this account / host / app mean to the business?* |
| Source | Telemetry: EDR logons, Entra sign-ins, BloodHound (AD/Azure) | People: SOC analysts, MSP partners, customer knowledge |
| Nature | Observed + potential access, baselines, counts | Intent, importance, exceptions, expectations, time-boxed notes |
| Gets wrong without the other side | Every edge looks equally important; scanners and admin tools look like huge blast radius | Lists of names with no idea where they actually reach |

**Machine Derived tells you how far a compromise can spread. Business Context tells you how much that matters and
which of those paths are expected.** Neither is a blast radius on its own.

## How Business Context changes blast radius
MasterBlaster's blast radius today is "accounts ↔ hosts, one hop, observed + BloodHound potential". Business Context
plugs into it at five points:

1. **Impact (how bad is it?)**
   - *Business-critical systems* (curated) become explicit importance components on hosts — the spec's own example:
     "the finance app nobody logs into is still business-critical and no telemetry will ever reveal that."
   - *Executives / high-touch users* raise the impact of any blast radius that contains them, in either direction.
   - Result: "compromise of WEB-PRD-04 reaches 23 hosts, **3 business-critical (payroll, ERP, backup)**, and
     **2 executives' workstations**" instead of "reaches 23 hosts".
2. **Expected vs unexpected edges (what is actually suspicious?)**
   - *Known IT admins* reaching every server is expected; a marketing user reaching a domain controller is not.
   - *MSP partner accounts* (curated partner per customer) are a known third-party access path — expected, but a
     separate supply-chain column in the blast radius.
   - Each edge gets `expected: true/false` with the business reason, so the blast radius highlights the paths that
     need a human.
3. **Noise removal (what should not count?)**
   - *Vulnerability scanners* and other known service systems authenticate everywhere; today they inflate
     every host's blast radius. Curated scanners/service systems are tagged and shown separately instead of mixed in.
   - *Whitelisted applications* explain process facts that would otherwise look "first seen" or rare.
4. **Time (is it expected right now?)**
   - *Important notes* with a validity window (travel, maintenance windows, planned migrations) turn an anomalous
     sign-in country or an unusual admin session into an expected one — only inside the window.
5. **Case linkage (is someone already on it?)**
   - *Tracked cases* tie a blast radius to an open case in the SIEM, so overlapping incidents are visible.

Business Context also covers what telemetry cannot see at all: entities that are **known but never observed** (a
critical system with no sensor, an executive with no recent sign-ins) are still part of the answer.

## The shared spine: one entity model
Both sides attach to the same entities, so the join is exact rather than name-guessing:

```
tenant (a tenant) ── customer (a customer: Sekoia community / Elastic space or data stream)
customer ─────┬─ host ──────────┬── machine facts   (logons, listeners, processes, role, BloodHound potential access)
           │                 └── business facts  (category, business-critical, owner, notes, expected-access rules)
           ├─ identity ──────┬── machine facts   (sign-ins, MFA, platforms, privileged, group membership)
           │   └─ alias      └── business facts  (role: IT / Executive / Service / Partner, notes, validity)
           ├─ person  (links identities of the same human — MB's person layer)
           └─ application ── business facts      (whitelist / blacklist / pending, notes)
```
- MB's **alias table and person layer** are the identity resolution for both sides (better than the legacy tool's per-record
  match keys, which become derived from it).
- The legacy tool's **curation workflow** (author, approval/dismissal, expiry, version, full audit) is the write path for every
  business fact, including MB's planned-but-unbuilt `manual_override_notes` and importance overrides.
- **Everything is per customer** (the legacy tool already handles 228 customers); MB's facts gain a `customer_id`.

## Delivery into the SIEM (push only)
The SIEM never calls MasterBlaster. The worker precomputes one **composite context** per entity and pushes it into
that customer's MasterBlaster destination (`masterblaster.context.*`): a Sekoia intake, an Elastic data stream, or
whatever the customer's connector provides. Events are ECS + `masterblaster.context.*`, so the content is the same for
every SIEM:

| `type` | Sections | Example `guidance` (what the SIEM's AI agent reads) |
|---|---|---|
| `identity_profile` | observed · potential · **business** | "j.doe is an IT administrator (business). Privileged: Domain Admins (potential). Signs in from France on Windows, MFA phishing-resistant (observed). Same person as svc_admin_jdoe." |
| `asset_profile` | observed · potential · **business** | "FS01 is a business-critical file server for payroll (business). 6 accounts have logged on, 2 admins, 1 MSP partner account (observed); 21 principals can control it (potential)." |
| `posture_change` | change · expected · impact · `severity_hint` | "Unexpected: marketing user m.smith can now control the domain controller DC01 (tier0) via nested group Helpdesk-Ops. Severity hint: critical." |
| blast radius (inside `asset_profile` / `identity_profile`, `blast.*`) | edges with `expected` + reasons, impact components | "Compromise of WEB-PRD-04 reaches 23 hosts: 3 business-critical, 1 DC; 2 unexpected paths (marketing user → DC). Scanner 10.0.0.9 excluded (vulnerability scanner)." |

Same rules as today: full state per event, `record_id` + `version`, explicit revoke, weekly snapshot, push only when
the summary changed, read-back verification. MB's REST API stays for analysts and tools, but no SIEM playbook
depends on it — this replaces the "SOAR playbook queries MasterBlaster" roadmap item.

## Architecture (one repo, one stack)
As built (the proposal's tree, updated to the code):
```
masterblaster/
  core/          tenants, customers, entities, aliases, persons; config & secrets; users/RBAC (partner-scoped)
  schema/        fields.yml (masterblaster.context fields) + canonical identity / host / alert / posture schemas
  connectors/    the ONLY SIEM-specific code: interfaces + sekoia/ + elastic/ + fake/ (tests)   ← see CONNECTORS.md
  normalization/ mapping engine + per-source mapping files (identity providers, EDRs, SIEM alerts)
  machine/       collection + derivation through the connectors' TelemetrySource              ← MasterBlaster today
  sources/       direct per-customer directory sources (BloodHound) and posture changes
  business/      labels, rules, time-bound context, approvals, importer                       ← legacy context tool today
  correlate/     impact components, expected/unexpected edges, noise exclusion, starter rules
  publish/       outbox, provisioning, snapshots, verification (via connectors)               ← legacy context tool today
  agents/        guidance for the SIEM's AI agent, runbooks, pilot readiness and evidence
  scheduler/     durable jobs: collection, directory pull, publishing (leases, resume, retries)
  api/           web UI (Jinja) + REST API for analysts, partners and tools
```
`correlate/` is the heart of 2.0: where business context changes the blast radius. `connectors/` is what keeps
everything else SIEM-agnostic.

## Build plan
The phases, their customer, exit criteria and status live in **[ROADMAP.md](ROADMAP.md)** (single source of truth).

## Decided in Phase 0
1. **Secrets (hybrid):** bootstrap secrets (DB passwords, signing key, encryption keys) as Docker file secrets;
   per-tenant SIEM credentials and per-customer destination keys encrypted in the database (Fernet, rotatable) and
   managed in the GUI.
2. **Database:** PostgreSQL 16, SQLAlchemy 2.0 (asyncpg) and Alembic; shared tables with `customer_id` and row-level
   security; the runtime connects as a non-superuser role so RLS always applies.

## Fix in MasterBlaster regardless
- `API_BEARER_TOKEN` is still the default placeholder from `.env.example` and should be rotated (HANDOFF.md).
- Two Sekoia API keys pasted into chat have not been rotated (HANDOFF.md).
- Postgres is published on host port 5432 in MB's compose file.
