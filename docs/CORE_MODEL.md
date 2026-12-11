# Core model (Phase 1)

```
tenant ──< customer >── partner ──< app_user (partner roles)
  │          │
  │          ├──< host ─┐
  │          ├──< identity ──> person
  │          ├──< application
  │          ├──< alias  (every form an entity appears as; one value → one entity per customer)
  │          ├──< known_address (egress / vpn / office / scanner / other)
  │          └──< audit_log (append-only)
  └── siem_type + settings (its SIEM connector; secrets encrypted)         app_user (SOC roles) sees all customers
```

## Tenancy
| Table | What | Row-level security |
|---|---|---|
| `tenant` | one tenant: `siem_type`, public `settings`, `secrets_encrypted` (SecretBox), `allow_writes` (gated writes, off by default) | no — admin code paths only |
| `partner` | an MSP partner organisation | no |
| `customer` | one customer inside a tenant (`external_id` = the SIEM's id), optional `partner_id`, `enabled` | `mb_customer_allowed(id)` |

- Settings are validated against the connector's `settings_schema()`; unknown or invalid values are rejected.
  `secret` fields are stored only encrypted and never written to the audit log.
- `sync_customers` upserts customers from the connector's directory. It never deletes: customers that disappear from the
  SIEM are reported as `missing`.

## Users and access
| Kind | Roles | Sees | Can |
|---|---|---|---|
| SOC | `viewer`, `editor`, `admin` | all customers | edit (editor+), administer everything (admin) |
| Partner | `partner_viewer`, `partner_editor`, `partner_admin` | only customers assigned to their partner | edit own customers (editor+), manage own partner's users (admin) |

`context_for(user)` builds an `AccessContext`; **`session_for(engine, ctx)` is the only way request handlers open a
database session**, so row-level security always follows the user. A partner with no customers sees nothing. Passwords
are scrypt-hashed (12+ characters); e-mail is unique case-insensitively; login takes the same time for unknown users.

## Entities and aliases
`aliases_for(type, value)` turns one value into every normalised form:

| Entity | Input | Aliases |
|---|---|---|
| host | `FS01.Corp.Local` | `fqdn:fs01.corp.local`, `hostname:fs01` |
| host | `10.0.0.5` | `ip:10.0.0.5` |
| identity | `CORP\JDoe` | `domain_sam:corp\jdoe`, `sam:jdoe` |
| identity | `J.Doe@Corp.com` | `upn:j.doe@corp.com` |
| identity | `S-1-5-21-…` / GUID | `sid:…` / `object_id:…` |
| application | `AnyDesk` | `app_name:anydesk`, `process_name:anydesk.exe` |
| application | `C:\…\AnyDesk.exe` | `path:…`, `process_name:anydesk.exe`, `app_name:anydesk` |

- `resolve(customer, type, value)` finds the entity from any form (most specific first) and reports `matched_on`;
  unknown values return `known=False`, never an error.
- `upsert(...)` creates or extends an entity. **Weak forms** (`hostname`, `sam`, `app_name`, `process_name`) only
  identify an entity when the input has nothing stronger, so `CORP\jdoe` and `OTHER\jdoe` (or `fs01.a.local` and
  `fs01.other.local`) are never merged. A form already owned by another entity is reported as a **conflict** and
  never re-pointed.
- Canonical names prefer strong forms (FQDN, UPN, `DOMAIN\user`) and are unique per customer.
- `link_person` links identities of one human (same customer); `match_address(customer, ip)` returns the known ranges
  containing an IP, most specific first.

## Audit
Every service call writes `audit_log` (actor, action, entity, before/after) in the same transaction. The runtime
role can insert but not update or delete audit rows. Audit rows of a customer follow that customer's row-level security;
rows without a customer (tenant/partner/user changes) are visible to, and can only be written by, all-customer sessions;
this is why the administration and API-token endpoints use a system session after checking access in code.

## Schema
`masterblaster/schema/fields.yml` defines every `masterblaster.context.*` field (type, description, `since`
version). The 36 fields already proven live in production are kept as v1; v2 adds case ids, business vocabulary, correlation and
posture-change fields; v3 adds correlated-profile fields (`observed.*`, `blast.*`); v4 renames `scope_id` to
`customer_id`. The schema is at version 4. `schema.fields.load()` validates names, types, duplicates and parent/child conflicts.
Connectors generate their SIEM artefacts from it (Phase 2).
