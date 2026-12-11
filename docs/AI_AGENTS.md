# AI agents (Phase 7)

The SIEM's AI agent uses MasterBlaster context the same way an analyst does: with plain searches over events that are
already in the SIEM. Nothing calls MasterBlaster at triage time.

That is the point. Without it, an agent works out blast radius per alert by running query after query and reasoning
over raw events: many tokens and searches per alert, repeated for the same hosts, worst during an alert storm. With
it, one search by entity name (`match_keys`) returns a record that already says what the entity is, what it can
reach, whether the access is expected (`expected`, `severity_hint`) and what to conclude (`guidance`, written to be
quoted). The guidance below tells the agent to search that first.

## Guidance
`masterblaster/agents/guidance.py` generates, from the event schema, in each SIEM's query syntax:
- **Instructions** (workspace level): where the context is, five search patterns (any entity via `match_keys`, the
  customer digest, a host's `asset_profile`, an account's `identity_profile`, recent posture changes), and twelve
  rules for reading results (newest per `record_id`, only `active` applies, follow and quote `guidance`, business
  criticality never lowers severity, expected access explains only when nothing else is suspicious, prohibited apps
  never benign, scanners, time-bound context, open cases, blast radius, posture changes, absence is neutral).
- **Runbook block** (per rule): *Legitimate scenarios* and *Investigation questions* for MasterBlaster context.
  Inserted between `<!-- masterblaster-context:start/end -->` markers; the rest of a runbook is never touched.

*Operations → Tenants → AI agents* shows both, with Copy, and the apply actions below. REST:
`GET /api/v1/admin/tenants/{id}/agent-guidance`.

| SIEM | Instructions | Runbooks |
|---|---|---|
| **Sekoia (Roy)** | no public API: paste into *Settings → AI agents → Alert/Case Investigation → Instructions* (workspace, or one community for a pilot); paste again when the guidance version changes | `GET/PUT /v1/sic/conf/rules-catalog/rules/{uuid}/runbook`: load the rules (read only), then one switch per rule: *Turn on* adds the block, *Turn off* removes it. The choice is saved; with platform writes on it is applied at once (**platform write**), otherwise *Apply saved choices* applies it once writes are on (web only). The previous text of each changed runbook is kept in the audit log. REST: `PUT /api/v1/admin/tenants/{id}/settings/runbooks`, `POST /api/v1/admin/tenants/{id}/runbooks` |
| **Elastic (AI Assistant)** | **apply (platform write)**: a Security AI Assistant *system prompt* named "MasterBlaster context" (created or updated). Needs an Enterprise licence (or trial) and an LLM connector; on a Basic licence the apply reports that clearly | none: the instructions carry everything |

## Pilot
On each customer's *Publishing & sources* page (SOC admins), **AI agent pilot**:
- **Readiness** (read only): platform writes and sending on, publishing on and destination provisioned, a snapshot
  delivered in the last week and verified in the SIEM, delivery not retrying, business context published,
  machine-derived profiles published, telemetry collection on.
- **Evidence** (read only, Sekoia): the customer's alerts updated in the last 7 days, how many have a verdict
  someone actually set (Roy or an analyst; by `updated_by_type`), and how many verdict analyses cite MasterBlaster,
  with examples. REST: `GET /api/v1/admin/customers/{id}/pilot/readiness`, `…/pilot/evidence?days=7`.
  Elastic: review AI Assistant conversations by hand.

Live checks (read only) against the pilot customer: 1,165 rules readable, runbooks present (no MasterBlaster block
yet); 577 alerts in 7 days, **none with an authored verdict**: Roy is not analysing that community yet, so the pilot
starts by turning Roy on there (a Sekoia setting, your call). Note the list API returns the verdict *uuid* with no
label (labels come from `/v1/sic/custom_verdicts`) and a default verdict on every alert, so only verdicts with an
analysis or an author count as evidence.

See [ROLLOUT.md](ROLLOUT.md) for the pilot procedure and rollout plan, and [PARTNER_GUIDE.md](PARTNER_GUIDE.md) for
MSP partners.
