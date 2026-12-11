# Correlate (Phase 6): Business Context changes the blast radius

Machine Derived facts say what happened and what could happen; Business Context says whether the business expects
it and how much it matters. Phase 6 joins them in one place (`masterblaster/correlate/`).

## One judge for everything
`judge.BusinessView` loads a customer's labels, active expected-access rules, active maintenance windows / change
projects, and directory group memberships (BloodHound) once. `access(subject, object, how=…)` answers:

| Output | How |
|---|---|
| `expected` + `expected_reason` | an active rule whose WHO matches the subject (identity, identity type, or a directory group the identity is in) and whose TARGET matches the object (host / application, asset role, or criticality), and whose HOW (logon types) covers what was observed; or an active maintenance window / change project naming either entity |
| `impact` | `object:<criticality>`, `subject:<identity type>`, `sensitivity:<…>` |
| `severity_hint` | expected → `low` on tier0/critical objects, else `info`; unexpected → `critical` (tier0 object or break-glass subject), `high` (critical object, executive VIP, regulated data), else `medium`; removals `info` / `low` |

Asset role comes from the curated label, or else from the machine-derived role (`web_server`, `database_server`,
`ci_runner` → `server`; `domain_controller`, `hypervisor`, `backup`, `workstation` as is; `dev` → `workstation`). Logon types map to the
vocabulary's HOW: interactive / unlock → `interactive`, RDP → `remote_interactive`, network → `network`, service,
batch.

The same judge scores posture changes (Phase 5c) and observed logons, so a rule means the same everywhere.

## Observed access, judged
Every host ↔ account edge in the context, blast-radius and profile views carries `expected`, `expected_reason`,
`impact`, `severity_hint`, `how`, `cached_credentials` and `excluded`. Noise is **listed, never counted**:
- built-in accounts (`SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`, …) and machine accounts (`…$`);
- identities labelled `service_account` doing only service / batch logons;
- logons whose every observed source is a scanner (a host labelled `scanner`, or one with an address inside a
  `scanner` known address), and edges on scanner hosts.

Blast-radius summaries now read e.g. *"4 account(s) seen here (1 more excluded as noise), 2 not covered by business
context reach 8 other hosts: 2 domain controllers, … - business criticality: 2 tier0"*.

![An account page](images/identity-page.png)
*The judge on an account page: each log-on expected or not covered, and the blast radius by criticality.*

## Composite events (published)
| Type | One per | Carries |
|---|---|---|
| `asset_profile` | host with machine facts | `observed.role` / `.exposure` / `.importance` / `.summary`, business `criticality` and `asset_role`, `blast.*` (accounts) |
| `identity_profile` | identity with machine facts (noise accounts excluded) | `observed.privileged` / `.summary`, `identity_type`, `criticality`, `blast.*` (hosts) |

`blast.*`: `window_days` (90), `count`, `excluded_count`, `unexpected_count`, `unexpected` (names), `items` (one line
per edge: `name (logon types; expected | UNEXPECTED | excluded: why)`), `summary`. Profiles contain no event counts
or timestamps, so they are **re-sent only when what they say changes** (a new account, a rule that flips an edge,
a new role). The blast radius travels inside the profiles rather than as a third event type: one event per entity.
Schema version 3 adds these fields (`fields.yml`); connectors' plans report the template / format drift.

## Starter detection rules
SIEM-neutral definitions in `correlate/rules.py`, rendered per SIEM; **applying is a platform write** (SOC admin,
platform writes on, audited). *Operations → Tenants → Detection rules* shows every rule rendered and
offers Apply; REST: `GET /api/v1/admin/tenants/{id}/rules`, `POST …/rules/apply`.

| Rule | Severity | Matches |
|---|---|---|
| critical unexpected posture change | critical | `type: posture_change`, `expected: false`, `severity_hint: critical` |
| high unexpected posture change | high | same with `severity_hint: high` |
| Tier Zero control added | critical | `change.kind: tier0_control_added`, `expected: false` |
| Global Administrator assigned | high | `change.kind: entra_role_added`, `change.object: Global Administrator` |
| unexpected access to a Tier Zero asset | high | `type: asset_profile`, `criticality: tier0`, `blast.unexpected` exists |
| unexpected group membership change | low | `change.kind: group_membership_added`, `expected: false` (ordinary groups; privileged ones fall under the critical / high rules) |

- **Elastic**: Elastic Security custom query rules (KQL) over `logs-masterblaster.context-*`, risk score from
  severity, created or updated through the Kibana detection-engine API (needs `kibana_url`).
- **Sekoia**: Sigma rules (`type: sigma`) in the rules catalog of the parent community, severity mapped to 25–95,
  existing rules with the same name updated; needs an alert type (the first listed, unless given).

## Alert view (read only)
*Signals → Alerts*: the customer's alerts in the SIEM (last 7 days; REST `?days=`, 1-30). Opening one judges what
it names: for an alert already collected, its stored assets (no SIEM search); otherwise the events behind it are read
(Sekoia: an invisible search job on `alert_short_ids`). It is judged with business context **as it
stood when the alert fired** (`correlate/alerts.py`):
- hosts, accounts (a Windows `DOMAIN\user` resolves to the person) and processes, with labels, groups (privileged
  first), observed facts;
- time-bound context active at that time, expected-access verdicts for each account on each host, recent posture
  changes on them;
- a lean: *supports a benign explanation* · *raises the severity* · *mixed* · *no context*, with the reasons on each
  side. A reading of context, not a verdict: the same context the AI agent receives through published events.

REST: `GET /api/v1/customers/{id}/alerts`, `GET /api/v1/customers/{id}/alerts/{alert}/context`. Connectors offer it through
the `alerts` capability (`list_alerts`, `alert_subjects`).

## Settings: starter rules and runbooks on / off
Per tenant. *Detection rules* page: one switch per starter rule (off until turned on); on creates or
re-enables it in the SIEM, off disables it there (never created only to be switched off). *AI agents* page: one switch
per SIEM rule for MasterBlaster's runbook block. With platform writes off the choice is saved and applied later
("Apply saved choices"). REST: `GET/PUT /api/v1/admin/tenants/{id}/settings/starter-rules` and `.../settings/runbooks`
(`{"name": ..., "enabled": true}`).

## Verified
`tests/test_correlate.py`: on 1.x's sample telemetry, curated rules flip edges between expected and unexpected (by
identity, identity type → machine-derived asset role, directory group, logon type); labels raise the severity of
what stays unexpected; a maintenance window makes edges expected while active; noise is excluded; profiles are
published, use only declared fields, and are re-sent only when a rule changes them; rules render for both SIEMs;
Sekoia apply creates / updates Sigma rules (mocked); apply is refused while platform writes are off. **Live on the
local Elastic stack**: the rendered critical-posture rule is applied through Kibana, a simulated `posture_change` is
published through the connector, and the rule raises a `critical` alert.
