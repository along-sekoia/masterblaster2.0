# Posture changes → native SIEM alerts

**Decision (2026-11-18):** BloodHound is a **direct, per-customer source** (CE or Enterprise API), not something
ingested through the SIEM. MasterBlaster diffs successive snapshots, judges each change against Business Context,
and publishes **`posture_change`** events through the SIEM connector. The SIEM raises **native alerts** with simple
rules on precomputed fields. MasterBlaster itself never alerts.

```
BloodHound (per customer) ──pull──► MasterBlaster: snapshot ─► diff ─► + Business Context ─► posture_change event
                                                                    (expected? impact?)          │ push (connector)
                                                                                                 ▼
                                                    SIEM: native rule on precomputed fields ─► alert / case
```

Best of both worlds:
- **Direct pull** keeps BloodHound's computed relationships (resolved controllers, admin rights, Tier Zero, Entra
  roles) instead of a flattened export.
- **The SIEM still sees AD/Entra changes** and can alert on them, without a SharpHound parser per SIEM.
- **Business logic lives in one place** (MasterBlaster), so the same judgement applies whatever the SIEM.

![Posture changes](images/posture-changes.png)
*A customer's posture changes in the web UI (Signals → Posture changes).*

## Change kinds
| `change_kind` | Detected from | Example |
|---|---|---|
| `tier0_control_added` / `_removed` | resolved controllers of Tier Zero objects | new principal can control a DC / Domain Admins / ADCS |
| `admin_rights_added` / `_removed` | identity → admin-rights edges | j.doe is now admin on SRV-12 |
| `controller_added` / `_removed` | host → controllers edges | new controller on the payroll server |
| `privileged_membership_added` / `_removed` | resolved (nested) membership of privileged groups | user is now effectively in Domain Admins |
| `group_membership_added` / `_removed` | every other group, nesting resolved (catch-all groups such as Domain Users / Everyone excluded) | j.doe joined FINANCE |
| `kerberoastable_enabled` · `asrep_roastable_enabled` | `hasspn`, `dontreqpreauth` | service account became Kerberoastable |
| `unconstrained_delegation_enabled` | delegation flags | host now trusted for unconstrained delegation |
| `password_reset_privileged` | newer `pwdlastset` on privileged accounts (adminCount or Tier Zero) | admin password changed |
| `entra_role_added` / `_removed` | Entra directory roles | Global Administrator assigned |
| `object_created` | `whencreated` | new computer/user in the domain |
| `ownership_added` / `_removed` | Entra: owners of app registrations, service principals, groups | j.doe now owns the Payroll app |
| `app_role_added` / `_removed` | Entra: service principals in directory roles | Sync service assigned Global Administrator |
| `azure_control_added` / `_removed` | Azure RBAC Owner / User Access Administrator (management groups and subscriptions are Tier Zero) | j.doe is Owner of a subscription |

Not detected yet: ADCS template findings (`adcs_vulnerable_template`), not in posture schema v1. Every change is
recorded, but some are never sent to the SIEM: ordinary group changes when the source alerts on `privileged` groups
only, and BloodHound diffs already reported from the audit log (their guidance says so). Published changes carry
`subtype` = the change kind.

Entra group membership (AzureHound `AZMemberOf`) reports as
`group_membership_*`, or `privileged_membership_*` for Tier Zero / role-assignable groups.

## Event shape (`masterblaster.context.type: posture_change`)
Published once, when the change is first detected (`event.action: posture_change_detected`). Weekly snapshots do
**not** re-send changes, so rules never fire twice for the same change.

| Field | Meaning |
|---|---|
| `masterblaster.context.change.kind` | one of the kinds above |
| `masterblaster.context.change.subject` / `.object` | who gained/lost what, on which object (+ ECS `related.user`, `related.hosts`) |
| `masterblaster.context.change.before` / `.after` | the relevant state on each side |
| `masterblaster.context.change.first_detected` | time of the snapshot that showed it |
| `masterblaster.context.change.source` | where the change came from (`bloodhound_ce`, or `audit_log`) |
| `masterblaster.context.change.collection_complete` | completeness verdict of the snapshot that showed it |
| `masterblaster.context.expected` | `true`/`false` from the expected-access rules and time-bound context |
| `masterblaster.context.expected_reason` | the rule or note that made it expected, or why not |
| `masterblaster.context.impact` | components: criticality of object/subject, identity type, sensitivity |
| `masterblaster.context.severity_hint` | `info` · `low` · `medium` · `high` · `critical`, computed below |
| `masterblaster.context.guidance` | plain-language sentence for analysts and the AI agent |

**`severity_hint`** (precomputed so SIEM rules stay trivial):
- `critical` — unexpected **and** the object is `tier0`, or the subject is `break_glass`
- `high` — unexpected **and** (object `critical`, or subject `executive_vip`, or a `regulated_*` sensitivity)
- `medium` — unexpected otherwise
- `low` — expected, but on `tier0`/`critical` objects (worth a trail)
- `info` — expected

Ordinary (non-privileged) group membership has its own scale, since a group's meaning is not curated: `low` when
someone joins one, `medium` when that account is an executive, IT admin, break-glass or critical / Tier Zero account,
`info` for removals and for expected joins (e.g. inside a change project naming the account).

**Which group changes alert** is a setting of each BloodHound source (*Alert on group membership changes*, on the
customer's *Publishing & sources* page; REST `PATCH /api/v1/admin/sources/{id}` with `membership_alerts`):
`all` (default) sends every membership change to the SIEM; `privileged` sends only administrative ones
(`privileged_membership_*`). Ordinary group changes are then still detected, recorded and shown in MasterBlaster
(marked "not sent to the SIEM") and still feed group-based expected-access rules. The choice is stored on each change
when it is detected, so switching to `all` later does not send earlier ordinary changes as late alerts.

## Guardrails (no alert floods)
- **Completeness check:** a snapshot in which a fact kind with at least 20 facts drops below half of the
  previous complete snapshot is marked incomplete; removals from it are held back until a complete snapshot confirms them.
- **Coverage:** controllers and admin rights are read only for objects MasterBlaster knows (bounded like 1.x). An
  object read for the first time (telemetry just discovered it) brings its existing relationships as its baseline,
  not as changes. Each snapshot records what it covered.
- **New fact kinds** (group membership, Entra ownership / roles / Azure control) get a silent baseline on the first
  pull that reports them, so upgrading never floods.
- **Freshness:** rely on BloodHound `lastseen` recency, not mere presence (CE keeps deleted objects until cleared).
- **Batching:** a single collection producing many changes for one subject is grouped into one event with a list.
- **Granularity:** changes are detected at collection frequency (CE has no scheduled collection; Enterprise does).
  Something that appears and disappears between two collections is not seen.

## Changes from the directory audit logs (2026-11-22)
The SIEM's Entra / Office 365 audit logs are collected as directory changes (docs/TELEMETRY.md). With the Sekoia
connection's **"Alerts from directory audit-log changes"** setting (`audit_change_alerts`) they also become posture
changes, judged like BloodHound's and published once (`origin: audit_log`, `change.source: audit_log`; no source /
snapshot). A disabled account or password reset is `high` for an identity that matters, else `low`; an admin consent
is `medium` unless expected (`info`). The same starter rules alert on them, near the time they happen rather than at the next BloodHound pull.

| Setting | Becomes a posture change |
|---|---|
| `off` (default) | nothing: the changes are stored and shown on the identity page only |
| `privileged` | joining / leaving a privileged group (BloodHound marks it Tier Zero), admin (tenant-wide) consent, a disabled account or a password reset of an identity that matters (privileged, break-glass, executive, IT admin, critical / tier0) |
| `all` | also ordinary group memberships, and every disabled account / password reset |

Kinds: `group_membership_added/removed`, `privileged_membership_added/removed`, `account_disabled`, `password_reset`,
`admin_consent_granted`. Guardrails: only changes from the last 24 hours (a backfill or a re-collection is history);
more than ten changes of one kind for one subject become one grouped change; an event already recorded is never
recorded twice; a membership change reported by one origin in the last 7 days is not reported by the other
(BloodHound's later diff of the same membership is stored but not published). On generated data with thousands of
membership changes a day, `all` would raise thousands of alerts: turn it on deliberately.

## Native SIEM rules (shipped as connector artefacts, applied only when approved)
**Sekoia** — custom detection rule (Sekoia query syntax):
```
event.dataset:"masterblaster.context" AND masterblaster.context.type:"posture_change"
AND masterblaster.context.expected:false AND masterblaster.context.severity_hint:("high" OR "critical")
```
**Elastic** — Elastic Security custom query rule (KQL), risk score mapped from `severity_hint`:
```
event.dataset : "masterblaster.context" and masterblaster.context.type : "posture_change"
and masterblaster.context.expected : false and masterblaster.context.severity_hint : ("high" or "critical")
```
Starter rule set (`correlate/rules.py`), each off until enabled: unexpected `critical` and unexpected `high` posture
changes, any unexpected `tier0_control_added`, `entra_role_added` for Global Administrator, unexpected access to a
Tier Zero asset (asset profiles with `blast.unexpected`), and a `low` rule for unexpected `group_membership_added`. Each connector renders these from one SIEM-neutral rule
definition; applying them to a tenant is a gated write, like provisioning.

## Relationship to the earlier SharpHound intake
The hand-built SharpHound/AzureHound formats (smart descriptions for Kerberoasting, ESC1, …) remain valid as a
*SIEM-side detection* source if a team wants raw collection data in the SIEM. MasterBlaster does not depend on them.

## Implementation (Phase 5c)
- **Schema** (2026-11-22): facts are posture-schema records ([POSTURE_SCHEMA.md](POSTURE_SCHEMA.md)); directory tools
  are registered adapters (`sources/directory.py`) and every pulled fact is checked against the schema before it
  reaches a snapshot.
- **Sources** (`masterblaster/sources/`): per customer, configured by SOC admins on the customer's *Publishing & sources*
  page (credentials encrypted), pulled on the customer's context loop (the tenant's `context_interval_hours`,
  default 6, the same schedule as its telemetry; a failed pull retries with back-off: 1, 2, 4, 8 minutes, then every 15) or on demand. Read only.
  BloodHound is the one source: it gives the current directory state (Active Directory, and Entra ID through
  AzureHound). Entra *changes* (memberships, consents, account changes) come from the audit logs in the SIEM
  (TELEMETRY.md, "Directory changes"). The Microsoft Graph source of Phase 5c was removed on 2026-11-22: everything
  it read is available from the SIEM or BloodHound.
  - **BloodHound CE** (`bloodhound.py`): signed API (1.x's HMAC scheme). One Cypher query per node type
    (Computer / User / Group / AZUser), one for Entra role edges, and one each for Entra group membership
    (`AZMemberOf`), ownership (`AZOwns`), service-principal roles and Azure Owner / User Access Administrator; resolved controllers of every Tier Zero object,
    nested members of Tier Zero / privileged groups (RIDs 512, 516, 518, 519, 544, 548, 549, 551), and, bounded like
    1.x, controllers and admin rights of hosts / identities MasterBlaster already knows. Objects not seen for
    `stale_days` (30) are ignored. Every group membership comes from one more Cypher query over `MemberOf` edges,
    nesting resolved by MasterBlaster: stored as `group_member` facts (attribute `direct`), shown on the identity /
    host page, and used by expected-access rules whose "who" is a group.
- **Facts → changes** (`posture.py`): `posture_fact` holds the current state; each pull is a `posture_snapshot`. New
  facts → `*_added` / `*_enabled` / `object_created` (created within 30 days); vanished facts → `*_removed`; a newer
  `pwdlastset` on a privileged account → `password_reset_privileged`. Guardrails as above: silent baseline (also per fact kind
  added later: the first pull that reports `group_member` for a source baselines it silently), incomplete
  snapshots (a kind with ≥ 20 facts dropping below half) hold removals, more than 10 changes of one kind for one
  subject become one grouped change.
- **Judging** (shared with observed access: `masterblaster/correlate/judge.py`, docs/CORRELATE.md): expected when an active expected-access rule matches subject and object (identity / identity type /
  directory group → host / application / asset role / criticality) or an active maintenance window / change project names either entity; impact and
  `severity_hint` exactly as in the table above (removals: `info`, `low` on Tier Zero).
- **Directory ground truth feeds the observed side**: BloodHound domain controllers get the `domain_controller` role
  without process telemetry; `unconstrained_delegation` and `tier_zero` become importance components; Tier Zero,
  adminCount, privileged-group or active privileged Entra-role identities count as privileged.
- **Publishing**: `posture_change` records are sent once (`event.action: posture_change_detected`); weekly snapshots
  never re-send them and they are never revoked when they age out (a revoke would re-trigger SIEM rules).
- **Verified live** against a local BloodHound CE 9.9.1 with SpecterOps' public sample data
  (`tests/test_bloodhound_live.py`): baseline ≈2,000 facts, then a SharpHound upload adding a Kerberoastable user to
  Domain Admins produced `privileged_membership_added` (Domain Admins and, nested, Administrators),
  `kerberoastable_enabled`, `object_created` and `tier0_control_added`, judged `critical` / unexpected.
