# MasterBlaster alert schema (v1)

The SIEM's own alerts are part of collection: read on the context loop, their assets resolved to MasterBlaster
hosts and identities, and open alerts counted in blast radius (docs/TELEMETRY.md, "Alerts"). Every SIEM's alerts are
normalized into the two records below **before** anything stores or counts them; links, blast radius, profiles and
entity pages read only these fields, never a SIEM's field names or status labels.

- **Machine-readable definition:** [`masterblaster/schema/alert.yml`](../masterblaster/schema/alert.yml), loaded with
  the identity and host schemas as one ([IDENTITY_SCHEMA.md](IDENTITY_SCHEMA.md), [HOST_SCHEMA.md](HOST_SCHEMA.md));
  `tests/test_identity_mapping.py` fails if a field is missing here.
- **Mapping:** [`masterblaster/normalization/sources/siem_alerts.yml`](../masterblaster/normalization/sources/siem_alerts.yml),
  one block per SIEM (Sekoia: verified). Alerts come from the SIEM's alert API, not from events: each API object is
  flattened to dotted keys (`urgency.current_value`, `status.name`) and mapped with the same engine as events
  (`mapping.api_records`). A new SIEM adds a block, and its connector calls the SIEM's alert API and hands the objects
  to the mapping ([CONNECTORS.md](CONNECTORS.md)).

## Records

### `alert`

One alert of the SIEM, as it stands now: status and urgency follow the SIEM (re-read whenever it is updated).

| Field | Type | Required | Role | Stored in | Meaning |
|---|---|---|---|---|---|
| `alert_id` | string | yes | dimension | siem_alert | The SIEM's alert id |
| `short_id` | string | | dimension | siem_alert | Short id analysts quote (Sekoia: `ALxxxx`) |
| `title` | string | | dimension | siem_alert | Alert title |
| `rule` | string | | dimension | siem_alert | Detection rule name |
| `urgency` | int 0-100 | | dimension | siem_alert | Urgency; 75 and above count as high (`alerts:open_high`) |
| `state` | enum: `open`, `closed` | yes | dimension | siem_alert | `closed`: closed, rejected, false positive, ...; anything being worked or not yet is `open` |
| `status` | string | | detail | siem_alert | The SIEM's own status label (Pending, Acknowledged, Closed, ...), shown, never interpreted |
| `created_at` | timestamp | | dimension | siem_alert | When the alert was raised |
| `updated_at` | timestamp | | dimension | siem_alert | Last change, status changes included |
| `last_seen` | timestamp | | dimension | siem_alert | Last event that fed it |
| `asset_ids` | list | | dimension | siem_alert_link | The SIEM assets (hosts, accounts) it involves |

### `alert_asset`

One asset an alert names, as the SIEM describes it; resolved once to a MasterBlaster host or identity (host: by
name, else any of its identifiers; account: its name in any form the resolver knows, else a unique email / UPN local
part, else a unique display name). Unknown assets are kept, unlinked, and retried locally by name.

| Field | Type | Required | Role | Stored in | Meaning |
|---|---|---|---|---|---|
| `asset_id` | string | yes | dimension | siem_alert_asset | The SIEM's asset id |
| `name` | string | | dimension | siem_alert_asset | Host name, or an account's user / display name |
| `asset_type` | enum: `host`, `account`, `other` | | dimension | siem_alert_asset | What it is |
| `identifiers` | list | | dimension | | Its other identifiers (EDR agent ids, emails, ...): tried for hosts when the name does not resolve |

Not in v1: the events behind an alert (the alert view reads them on demand), comments, cases, MITRE techniques.
