# Adding a source (identity provider, EDR, directory tool)

MasterBlaster computes on one canonical schema (`masterblaster/schema/`): identity records
([IDENTITY_SCHEMA.md](IDENTITY_SCHEMA.md): sign-ins, MFA, risk, directory changes), host records
([HOST_SCHEMA.md](HOST_SCHEMA.md): processes, network connections, log-ons), the SIEM's alerts
([ALERT_SCHEMA.md](ALERT_SCHEMA.md)) and directory posture ([POSTURE_SCHEMA.md](POSTURE_SCHEMA.md)). A source is
supported when its data can be turned into those records. Nothing downstream (facts, roles, exposure, blast radius,
posture changes, profiles) knows which vendor produced them.

| | When | Work |
|---|---|---|
| **A. Mapping file** | The source already reaches the SIEM through its own intake (Okta, Google Workspace, Duo, CrowdStrike, SentinelOne, ...) | One YAML file + a few sample events. No code. |
| **B. Post canonical records** | No intake exists, or you control the producer (a script, an internal app, a log shipper) | Send events in the schema's own field names (identity and host records); MasterBlaster reads them as-is. |
| **C. Directory adapter** | A directory / attack-path tool read through its own API (BloodHound today) | One adapter module returning posture records ([POSTURE_SCHEMA.md](POSTURE_SCHEMA.md)); everything after the pull is shared. |

**A new EDR on Sekoia may need nothing at all.** The generic `ecs_endpoint.yml` reads processes, network
connections and log-ons in standard ECS fields from every intake (`event.category` process / network /
authentication, `host.*`, `process.*`, `source.*` / `destination.*`, `user.*`). If Sekoia's parser for the EDR fills
those fields, its data is collected already. Write a file for it only when it puts data elsewhere (CrowdStrike's
embedded `network_accesses`) or when you want its own status and terms: its file then claims its events, and the
generic source leaves them alone (`fallback`, below).

## A. Mapping file

One file per source: `masterblaster/normalization/sources/<source>.yml`. The engine
(`masterblaster/normalization/mapping.py`) uses it for **both** collection paths, so they cannot drift apart:

- **raw events**: each event is recognized and turned into records;
- **summaries**: the SIEM translator generates its grouped queries from the same file (Sekoia: SOL, grouped by the
  paths of the record's dimension fields; change logs (`collect: events`) are read event by event).

### Skeleton

```yaml
source: okta                     # unique name
title: Okta System Log
platform: okta                   # schema `platforms` value (add it to masterblaster/schema/identity.yml if new)

siems:
  sekoia:                        # one block per SIEM: field paths are what THAT SIEM's parser produces
    status: draft                # draft: from the parser definition only | verified: checked on real events
    collect_with: sign_in        # canonical stream whose collection reads it (sign_in; or authentication when the
                                 # events are tagged as log-ons, like Office 365 audit sign-ins)
    recognize: {field: sekoiaio.intake.dialect, eq: okta}     # which events belong to this source
    raw_terms: ['sekoiaio.intake.dialect:"okta"']             # SIEM search terms for the raw path (a superset)
    dialects: ["okta"]           # the intake dialect(s) it arrives as: one count per window answers presence for
                                 # every source (leave out if unknown: the source then counts its own events)
    records:
      sign_in:
        when: {field: event.action, in: [user.session.start, user.authentication.sso]}
        fields:
          identity: {from: [user.email, user.name, user.id]}
          country: {from: [source.geo.country_iso_code, source.geo.country_name], transform: country}
          app_name: {from: okta.system.target.displayName}
          sign_in_type: interactive                            # a constant
      auth_method: { ... }
      risk: { ... }
```

An EDR (host records; no `platform`, each record's stream defaults to the schema's: `process_start`,
`network_connection`, `authentication`):

```yaml
source: sentinelone
title: SentinelOne
siems:
  sekoia:
    status: draft
    recognize: {field: sekoiaio.intake.dialect, eq: sentinelone}
    raw_terms:
      process_start: ['sekoiaio.intake.dialect:"sentinelone"']
    records:
      process:
        when: {field: event.category, eq: process}
        fields:
          host_id: {from: [agent.id, host.name]}
          host_name: {from: host.name}
          image_path: {from: [process.executable, process.name], default: unknown}
          parent_path: {from: process.parent.executable}
          user_name: {from: user.name}
          account: {fn: {name: domain_account, args: {user: user.name, domain: user.domain, skip_machine: true}}}
      logon:
        when: {field: event.category, eq: authentication}
        fields:
          account: {fn: {name: domain_account, args: {user: user.target.name, domain: user.target.domain}}}
          host_id: {from: [agent.id, host.name]}
          host_name: {from: host.name}
          logon_type: {from: action.properties.LogonType, match: compact, map: {10: 10, remoteinteractive: 10}, map_only: true}
```

### Conditions (`recognize`, `when`)

```yaml
{field: a.b, eq: value}          {field: a.b, ne: value}          {field: a.b, in: [v1, v2]}
{field: a.b, exists: true}       {all: [cond, ...]}               {any: [cond, ...]}       {not: cond}
```
`recognize` must match only this source's events (an intake dialect is the safest key). A list field (Sekoia's
`event.category`) matches when any of its values does.

### Generic sources and claims (`fallback`)

`fallback: true` marks a generic source (`ecs_endpoint.yml`). For each of its records it reads only the events no
other source claims: a source claims an event when it recognizes it and has a record in the same stream, or a record
of a kind this one yields to (schema `yields_to`: a `logon` yields to `sign_in`, `auth_method` and `risk`, so a cloud
sign-in is never also a log-on). The exclusion is generated, in SOL and on the raw path alike: adding a specific
source never needs an edit to the generic one. Generic sources load first, so their raw search terms keep their
place.

### Field specs

| Key | Meaning |
|---|---|
| `from` | a path or a list of paths: the first non-empty value wins (`identity: {from: [user.email, user.id]}`) |
| constant | `sign_in_type: interactive`, `state: atRisk` |
| `map` | value table, keys compared in lower case (`{signinlogs: interactive}`); unmatched values pass through unless `map_only: true` |
| `map_only` | values missing from `map` become `default` (or unknown) instead of passing through |
| `match: compact` | also ignore `_` and spaces when looking up `map` (`RemoteInteractive`, `remote_interactive`, `Remote Interactive`) |
| `default` | used when nothing was read, and for values `map_only` rejects |
| `missing` | used when nothing was read (then `default` covers only rejected values: `outcome` is `success` when absent, `failure` when anything but success) |
| `null_values` | vendor placeholders that mean unknown (`[unknown-host]`, `["-"]`) |
| `transform` | `country` (names / codes → ISO alpha-2), `lower`, `upper`, `bool`, `int`, `str`, `timestamp` (→ ISO time, UTC), `str_list` (→ list of strings), `join` (list → `a,b`), `unwrap` |
| `fn` | a named function for what a table cannot express: `list_param` (one named item of a `[{name, value}]` list, e.g. Office 365 `modified_properties`), `list_names` (the names in such a list), `domain_account` (`DOMAIN\user` from `user` / `domain` paths; options `upn_as_is`, `skip_machine`, `skip_domains`), `values_under` (every value under a path prefix, e.g. an alert asset's identifiers); with `output:` when it returns several fields |

Record keys besides `when` / `fields`: `collect_with` (the stream that reads it), `status`, `collect: summary` (a change-log record whose fields are all single values can be grouped by the SIEM instead of read event by event, e.g. Entra memberships), and `each`: paths of
parallel list fields, one record per item (CrowdStrike's `network_accesses`: SOL returns lists, raw search single
values; both work).

Leave a field out when the source cannot tell: it stays **unknown**, which is different from `false`.

### Identity

`identity` usually lists several paths. Summaries group by the **first** one only; rows without it are asked again by
the next (e.g. email, else object id for service principals). Never put a value that changes on every event first
(some tenants generate a new `user.id` per sign-in).

### Limits (Sekoia)

- at most 16 group-by fields per record (the paths its dimension fields read, plus `each`); loading fails above
  that. Condition fields (`recognize`, `when`) are applied by the query and never grouped;
- never use long free text as a dimension (SOL returns it empty when grouped): command lines and hashes are
  `detail`;
- list fields work in conditions, in change logs (`collect: events`) and through `each`, not as plain dimensions;
  SOL returns a one-item list flattened into `<field>.<key>` scalars, which `list_param` / `list_names` read too;
- **raw path**: a source with its own search terms for a stream reads only its own jobs' events, so an event two
  jobs return is read once. Identity sources' terms must still not overlap (`test_raw_terms_never_overlap`).

### Steps

1. **Find the fields.** The SIEM's parser definition says what lands where. On Sekoia, read-only:
   `GET /v1/ingest/formats?search=<name>` then `GET /v1/ingest/formats/<uuid>` (its `parser` stages and
   `taxonomy`). This is how the Okta, Google Workspace and Duo drafts were written.
2. **Write the mapping** with `status: draft`.
3. **Add sample events** shaped like the SIEM's output: identity sources to
   `tests/test_identity_mapping.py::draft_events` (and the records you expect to
   `test_draft_mappings_make_the_expected_records`); EDRs to `tests/test_summaries.py::make_events`
   (`tests/test_host_mapping.py::test_a_new_edr_is_one_mapping_file` shows a complete made-up EDR).
4. **Run the tests.** They check that every record is valid against the schema, that the generated summaries equal
   the raw path exactly (`test_native_equals_raw_for_every_identity_source`,
   `test_native_summaries_equal_raw_events`), and that identity sources never leak into log-ons.
5. **Verify on real data**, then set `status: verified` (below).
6. Update the coverage table in IDENTITY_SCHEMA.md.

### Verifying a draft

With real events in the SIEM (read-only):
1. Pull a sample of the source's raw events and run them through the mapping: every record valid, the fields you
   expect filled (unknown where the source cannot tell).
2. For one day, compare the generated summary totals with the SIEM's own count of the source's events.
3. Check the identity resolves to the same person as in the other sources (same email / UPN).

## B. Posting canonical records

Send events whose fields are already the schema's: identity records under `masterblaster.identity.*` (example in
[IDENTITY_SCHEMA.md](IDENTITY_SCHEMA.md#posting-records-directly)), host records under `masterblaster.host.*`
(example in [HOST_SCHEMA.md](HOST_SCHEMA.md#posting-records-directly)). MasterBlaster's built-in `masterblaster`
source reads them; it is generated from the schema, so new fields are picked up without a mapping change. Posted host
records are claimed like any source's: the generic ECS source never reads them twice. Validate a record before
sending it with `masterblaster.normalization.schema.validate`. (Alerts come from the SIEM's alert API and directory
posture from directory adapters, so neither is posted as events.)

On Sekoia the ingest must keep those fields: an intake with a custom format generated from the schema. Creating that
intake is a platform write and needs approval like any other.

## Current sources

| Source | File | Sekoia status | Notes |
|---|---|---|---|
| Microsoft Entra ID | `entra_id.yml` | verified (sign-ins, risk); draft (audit log) | sign-ins (4 categories), ID Protection risk; AuditLogs: membership, account changes, built on generated data |
| Office 365 audit | `office365.yml` | verified (sign-ins); draft (directory) | sign-ins: UserLoggedIn / UserLoginFailed only, MFA unknown; membership, app consent and account changes (record type 8), built on generated data |
| Okta | `okta.yml` | draft | sessions, SSO, MFA verifications, Okta risk |
| Google Workspace | `google_workspace.yml` | draft | login audit; MFA and login type from the parameter list |
| Cisco Duo | `duo.yml` | draft | authentications; Sekoia does not map the factor or the application |
| Posted records | generated | verified | `masterblaster.identity.*`, `masterblaster.host.*` |
| Endpoint events in ECS (generic) | `ecs_endpoint.yml` | verified | `fallback`: processes, network connections, log-ons from Defender XDR, Windows logs and any EDR Sekoia parses into ECS |
| CrowdStrike Falcon | `crowdstrike_falcon.yml` | verified | processes (detections, Vertex events) and their embedded network accesses; no log-ons (its LogonType is a placeholder) |
| SIEM alerts | `siem_alerts.yml` | verified | the SIEM's own alerts and their assets, from its alert API ([ALERT_SCHEMA.md](ALERT_SCHEMA.md)) |

## C. Directory adapters

Directory and attack-path tools (BloodHound CE / Enterprise today) are read through their own APIs, as graphs, not
as events through the SIEM, so a mapping file cannot express them. Each is one adapter module that registers a
`DirectoryKind` in `masterblaster/sources/directory.py`: its settings (public / secret), how to build a client, and
`pull(client, known_host=, known_identity=, stale_days=, now=)` returning `PullResult` with facts in the posture schema
([POSTURE_SCHEMA.md](POSTURE_SCHEMA.md); `from_record(kind, record)` builds a fact from a schema record). Facts
outside the schema are dropped and counted. Everything after the pull is shared: snapshots, diffs into posture
changes, guardrails, judging, severity, publishing, derived facts. The new kind also goes into
`SOURCE_KINDS` (`masterblaster/sources/models.py`) and the `customer_source.kind` constraint built from it (a
migration). `tests/test_posture_schema.py` registers a made-up tool this way.
