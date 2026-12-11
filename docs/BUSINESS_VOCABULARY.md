# MasterBlaster 2.0 — Business Context vocabulary

Status: **approved as the starting point (2026-11-18).** Applies to the Business Context side of MasterBlaster 2.0.
Curated per customer (a customer: Sekoia community, Elastic space, ...) by the customer's MSP partner (and the SOC). Every list below is **fixed**: values
are chosen, not typed. Free text exists only in owners, department and notes.

## Layer 1 — Labels on entities

### 1. Criticality (hosts, applications, identities)
| Value | Meaning | Examples |
|---|---|---|
| `tier0` | Controls identity or the whole environment; compromise = full compromise | Domain controllers, Entra Connect, PKI/ADCS, identity admins |
| `critical` | Business stops or is legally exposed if compromised | Payroll, ERP, EHR, core file server, CEO |
| `high` | Significant impact, limited to a function | Department servers, finance users |
| `standard` | Normal business asset *(default)* | Most workstations and users |
| `low` | Little business impact | Kiosks, lab machines, test accounts |

### 2. Asset role (hosts) — business view; confirms or corrects the machine-derived role
`domain_controller` · `server` · `workstation` · `network_device` · `security_tool` · `scanner` · `backup` ·
`hypervisor` · `remote_access_gateway` · `other`

### 3. Identity type (identities / persons)
| Value | Typical rule to add (none is built in) | Built-in effect |
|---|---|---|
| `standard_user` *(default)* | own workstation(s) | — |
| `it_admin` | `server`, `workstation`, `network_device` | criticality floor `high` |
| `executive_vip` | own devices | criticality floor `critical`; unexpected access is at least `high` |
| `service_account` | the hosts it runs on | service / batch logons are noise (excluded); any other logon needs a rule |
| `shared_account` | listed hosts | — |
| `break_glass` | none (every use should stand out) | criticality floor `tier0`; unexpected use is always `critical` |
| `msp_technician` | what the MSP manages (supply-chain path) | — |
| `vendor` | listed hosts / apps, time-bound | — |
| `contractor` | as `standard_user`, time-bound | — |

### 4. Data sensitivity (hosts, applications) — optional
`regulated_pii` · `regulated_payment` · `regulated_health` · `regulated_financial` · `confidential` · `internal`
*(default when unset: not stated)*. Any `regulated_*` value raises impact.

### 5. Application trust (applications)
| Value | Replaces | Effect on the AI agent (Roy, Elastic AI Assistant, ...) |
|---|---|---|
| `approved` | whitelist | legitimate explanation only if nothing else is suspicious |
| `prohibited` | blacklist | raises suspicion, never benign |
| `under_review` | pending | no exception; treated as unknown |

### 6. Ownership (hosts, applications; identities: business owner and department) — optional
`business_owner` (person) · `technical_owner` (person; not on identities) · `department` (free text).

## Layer 2 — Expected-access rules
A rule says which access is normal, so blast-radius edges can be marked **expected** or **unexpected**.

```yaml
rule:
  customer: <customer id>                     # rules never cross customers
  who:                                  # one of
    identity_type: it_admin             #   an identity type
    # identity: <canonical id>          #   or one identity / person
    # group: <AD/Entra group>           #   or a directory group
  may_access:                           # one of
    asset_role: server                  #   an asset role
    # criticality: [standard, low]      #   or a criticality band
    # asset: <host id>                  #   or one host / application
  how: [interactive, remote_interactive, network]   # optional; default any
  valid_from: 2026-12-01T00:00Z         # optional
  valid_until: 2027-03-01T00:00Z        # optional (vendors, contractors, projects)
  reason: "IT team manages all servers" # required, shown to analysts and the AI agent
```
Built in (no rule needed):
- `scanner` hosts, and logons coming only from scanners → **excluded** from blast-radius counts and listed separately
- `service_account` doing only service / batch logons → excluded; any other logon needs a rule
- `break_glass` → unexpected use is always rated `critical`

There are **no default rules**: everything else, `it_admin` and `msp_technician` access included, is expected only
when a rule (or an active `maintenance_window` / `change_project` naming the host or account) says so. Add rules
such as "it_admin → server" per customer.

![Expected access](images/expected-access.png)
*Rules in the web UI (Business context → Expected access).*

## Layer 3 — Time-bound context
| Type | Effect |
|---|---|
| `maintenance_window` | admin/maintenance activity on the listed assets is expected inside the window |
| `travel` | sign-ins from the listed countries are expected for the listed person inside the window |
| `change_project` | new access paths/apps for the listed assets are expected inside the window |
| `open_case` | links a SIEM case to the listed entities; overlapping alerts are flagged |
| `general_note` | context only; no rule effect |

All carry `valid_from` / `valid_until`; expiry is pushed to the SIEM the moment it happens (as today).

## What each label does
| Label | Blast radius | AI agent guidance |
|---|---|---|
| Criticality | impact components ("3 critical, 1 tier0") | severity floor; never lowers severity for `tier0`/`critical` |
| Asset role | groups edges ("2 DCs, 11 workstations") | names the asset's business function |
| Identity type | matched by rules (`identity_type`); criticality floors | "known IT admin" / "executive" / "break-glass used" |
| Sensitivity | raises impact | "holds regulated health data" |
| App trust | explains or flags process facts | approved / prohibited / under review wording |
| Rules | `expected: true/false` + reason on every edge | "unexpected: marketing user → domain controller" |
| Time-bound | expected only inside the window | "matches the travel note valid until …" |

## Mapping imported data
| Imported value | 2.0 value | Notes |
|---|---|---|
| App `whitelist` / `blacklist` / `pending` | trust `approved` / `prohibited` / `under_review` | 1:1 |
| User `User` / `IT` / `Executive` | identity type `standard_user` / `it_admin` / `executive_vip` | 1:1; criticality floors apply |
| System `DC` | role `domain_controller`, criticality `tier0` | |
| System `Server` / `PC` / `Network` | role `server` / `workstation` / `network_device` | criticality `standard` until set |
| System `IVS` (vulnerability scanner services) | role `scanner` (host), or a `scanner` known address when only an IP is given | excluded from blast-radius counts |
| System `IP` | no role; becomes a **known address** on the customer (egress IP, VPN range) | not a host; used for sign-in context |
| System `Other` | role `other` | review |
| Important note | time-bound `general_note` (to make it a `travel` / `maintenance_window`, add that item and close the note) | keeps its validity window |
| Misc note | `general_note` without window | |
| Active case | time-bound `open_case` | closed cases stay as history |
| Partner (per client) | the customer's **MSP partner**; its users curate the customer | |

Fields that have no source today (criticality beyond the defaults, sensitivity, ownership, rules) start empty and
are filled in by each MSP partner.

## Curation by MSP partners
- A partner user can only see and edit the customers assigned to their partner.
- Roles: `partner_viewer`, `partner_editor`, `partner_admin` (manages their own users); the SOC keeps
  `viewer` / `editor` / `admin` across all customers.
- Every change keeps author, timestamp, version and history (as the legacy context tool does today); `tier0`/`critical` changes and
  `break_glass`/rule deletions made by a partner take effect only after SOC approval (never needed for the SOC).
