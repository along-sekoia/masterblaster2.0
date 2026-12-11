# MasterBlaster host schema (v1)

Every endpoint source (an EDR, Windows event logs, Sysmon, or anything else that reports what runs on a host) is
normalized into the records below **before** MasterBlaster folds anything. The fact store (processes, listeners,
host ↔ account links), the derived role and exposure, importance and the blast radius read only these fields,
never a vendor field. Supporting a new EDR therefore means filling these fields, nothing else: one mapping file
([ADDING_A_SOURCE.md](ADDING_A_SOURCE.md)).

- **Machine-readable definition:** [`masterblaster/schema/host.yml`](../masterblaster/schema/host.yml), loaded with
  [`identity.yml`](../masterblaster/schema/identity.yml) as one schema ([IDENTITY_SCHEMA.md](IDENTITY_SCHEMA.md));
  `tests/test_identity_mapping.py` fails if a field is missing here.
- **Validation:** `masterblaster.normalization.schema.validate(kind, record)`.
- **Mappings today (Sekoia):** `ecs_endpoint.yml` (generic: Microsoft Defender XDR, Windows logs and any EDR the
  SIEM parses into ECS) and `crowdstrike_falcon.yml`. Both verified: records identical, event by event, to the
  hand-written 1.x mapping they replaced on 2026-11-22.

## Principles

The identity schema's principles hold (unknown is not false; vendor-neutral values; roles decide what is grouped).
Specific to hosts:

1. **A host is its agent id, else its name.** `host_id` is the EDR's agent / sensor id when the source has one,
   else the host name; MasterBlaster links the two forms of one host through its alias table.
2. **Accounts as `DOMAIN\user`.** Process and log-on accounts are written `DOMAIN\user` when the source gives a
   domain, so the Windows form of a person meets its directory form (`user@domain`) on one identity. Built-in and
   machine accounts (`NT AUTHORITY`, `name$`) are not people: a process run by one has no `account`.
3. **Generic first, specific wins.** A generic source (`fallback: true`: `ecs_endpoint`) reads standard fields from
   every intake; a source with its own file claims its events, and the generic source then leaves them alone. A
   cloud sign-in is never also a log-on (`logon` yields to `sign_in`, `auth_method`, `risk`).
4. **Free text is never grouped.** Command lines and hashes are read on the raw path only (role `detail`); the fact
   store keeps neither.

## Records

### `process`

A process started on a host. Default stream: `process_start`.

| Field | Type | Required | Role | Stored in | Meaning |
|---|---|---|---|---|---|
| `host_id` | string | yes | dimension | host, alias | Host: the EDR agent / sensor id, else the host name |
| `host_name` | string | yes | dimension | host | Host name |
| `os` | string | | dimension | host_fact | Operating system family (windows, linux, macos) |
| `image_path` | string | yes | dimension | host_process_seen | Executable path, else its name (`unknown` when the source names neither) |
| `parent_path` | string | | dimension | host_process_seen | Parent process executable path, else its name |
| `user_name` | string | | dimension | | Account name that ran it |
| `account` | string | | dimension | host_user_seen | The account as `DOMAIN\user` (links the host to a person); empty for system and machine accounts |
| `command_line` | string | | detail | | Command line (raw path only: never grouped, not stored) |
| `hash_sha256` | string | | detail | | Executable SHA-256 (not stored) |
| `timestamp` | timestamp | yes | dimension | first / last seen | When (UTC) |

### `network_connection`

A network connection with a local port on a host: listeners, and whether an external peer reached them. Default
stream: `network_connection` (an EDR that embeds connections in process events, like CrowdStrike, reads them with
the processes: `collect_with: process_start`).

| Field | Type | Required | Role | Stored in | Meaning |
|---|---|---|---|---|---|
| `host_id` | string | yes | dimension | host, alias | as above |
| `host_name` | string | yes | dimension | host | as above |
| `os` | string | | dimension | host_fact | as above |
| `local_ip` | string | yes | dimension | host_listener | Address on the host |
| `local_port` | int | yes | dimension | host_listener | Port on the host (ephemeral ports are dropped when folded) |
| `remote_ip` | string | yes | dimension | host_listener (external peer seen) | Peer address |
| `remote_port` | int | yes | dimension | | Peer port |
| `direction` | string | yes | dimension | | `inbound` / `outbound` as the source reports it; `inbound` when it does not |
| `process_name` | string | | dimension | host_listener | Process that owns the socket |
| `timestamp` | timestamp | yes | dimension | first / last seen | When (UTC) |

### `logon`

An account logged on to a host (Windows 4624 / 4625, Defender DeviceLogonEvents, an EDR's log-on events). Default
stream: `authentication`. Yields to `sign_in`, `auth_method` and `risk`: an event an identity source maps is never
also a log-on.

| Field | Type | Required | Role | Stored in | Meaning |
|---|---|---|---|---|---|
| `account` | string | yes | dimension | host_user_seen, identity | The account, `DOMAIN\user` when the source gives a domain |
| `host_id` | string | yes | dimension | host, alias | The host logged on to (agent id, else name) |
| `host_name` | string | yes | dimension | host | as above |
| `source_host` | string | | dimension | host_auth_edge | Where from: workstation name, agent id or address |
| `logon_type` | int: 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13 | | dimension | host_user_seen (logon-type bits) | Windows logon type: 2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 10 remote interactive, 11 cached interactive, ... |
| `outcome` | enum: `success`, `failure` | | dimension | | Result |
| `timestamp` | timestamp | yes | dimension | first / last seen | When (UTC) |

Not in v1: process and session ids (per event, never a fact), file, registry and DNS events.

## Posting records directly

A producer with no intake (a script, an in-house agent) can send host records already in this schema to any SIEM
ingest whose parser keeps the fields. MasterBlaster reads them through its built-in `masterblaster` source, generated
from the schema; posted records are claimed like any source's, so the generic ECS source never reads them twice:

```json
{"timestamp": "2026-11-22T10:15:00Z",
 "masterblaster.host.record": "process",
 "masterblaster.host.process.host_id": "agent-7f3a",
 "masterblaster.host.process.host_name": "kiosk-1",
 "masterblaster.host.process.image_path": "C:\\Kiosk\\app.exe",
 "masterblaster.host.process.account": "CORP\\kiosk"}
```

`masterblaster.host.record` is `process`, `network_connection` or `logon`; every other field is
`masterblaster.host.<record>.<field>` with the names above (ports and logon types may be numbers or numeric strings).
On Sekoia this needs an intake whose format keeps those fields; creating it is a gated platform write.
