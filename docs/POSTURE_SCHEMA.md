# MasterBlaster posture schema (v1)

The current state of a customer's directory (Active Directory, Entra ID, Azure RBAC), as facts. Each directory pull
is a set of these records; MasterBlaster diffs successive pulls into posture changes, judges them against Business
Context and publishes them ([POSTURE_CHANGES.md](POSTURE_CHANGES.md)). Snapshots, diffs, guardrails, severity,
publishing and the derived facts (privileged identities, domain controllers, Tier Zero) read only these fields.

- **Machine-readable definition:** [`masterblaster/schema/posture.yml`](../masterblaster/schema/posture.yml), loaded
  with the identity, host and alert schemas as one; `tests/test_identity_mapping.py` fails if a field is missing here.
- **Validation:** every fact a directory source returns is checked (`masterblaster/sources/directory.py`,
  `checked`); facts outside the schema are dropped and counted (`facts_invalid` in the source's last-run stats),
  never stored.
- **Sources:** directory tools are graph APIs, not events through the SIEM, so each is an adapter registered in
  `masterblaster/sources/directory.py` (`DirectoryKind`: settings, client, `pull` returning these records).
  BloodHound CE / Enterprise is registered today (`bloodhound.py`). A second tool (e.g. another attack-path tool,
  an identity-security product) is one adapter module; everything after the pull is shared. Its kind also needs
  adding to the `customer_source.kind` constraint (a migration).

Every fact is a relation: `subject` → `object` (`object` empty for per-principal facts). Types for `subject_type` /
`object_type`: `host`, `identity`, `group`, `other`. Names are as the source spells them; MasterBlaster links them to
its hosts and identities (UPN, `DOMAIN\sam`, host name).

## Records

### `principal`

A directory principal (host or identity) and its state.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `subject` | string | yes | Name (host FQDN, user UPN / name) |
| `subject_type` | enum | yes | `host` or `identity` |
| `created` | timestamp | | When the directory created it (`object_created` changes) |
| `enabled` | bool | | Enabled account / computer |
| `tier_zero` | bool | | The source marks it Tier Zero (hosts) |
| `privileged` | bool | | adminCount or Tier Zero (identities) |
| `password_set` | timestamp | | Last password set (`password_reset_privileged`) |
| `sam` | string | | sAMAccountName (links the Windows form of an account) |
| `domain` | string | | Domain |
| `upn` | string | | userPrincipalName (links the directory form) |

### `flag`

A security-relevant property a principal has; absent means it does not.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `subject` | string | yes | The principal |
| `subject_type` | enum | yes | |
| `object` | enum: `domain_controller`, `tier_zero`, `unconstrained_delegation`, `admin_count`, `kerberoastable`, `asrep_roastable` | yes | The flag |

### Relations

| Record | subject → object | Attributes |
|---|---|---|
| `controls` | controller → controlled object (resolved: GenericAll, WriteDacl, ...) | `tier_zero` (the object) |
| `member_of` | member → privileged / Tier Zero group (nested-resolved) | `tier_zero` |
| `group_member` | member → ordinary AD group (catch-all groups left out; nesting resolved) | `direct` |
| `admin_to` | identity → host it is local admin on | |
| `entra_role` | user → Entra directory role | `tier_zero` (privileged role), `assignment` (`active` / `eligible`) |
| `entra_group_member` | member → Entra group (nesting resolved) | `direct`, `tier_zero` (role-assignable / Tier Zero group) |
| `owns` | user → app registration / service principal / group | `target_kind`, `right`, `tier_zero` |
| `app_role` | service principal → directory role | `target_kind`, `right`, `tier_zero` |
| `azure_control` | principal → management group / subscription / resource (Owner, User Access Administrator) | `target_kind`, `right`, `tier_zero` (management groups, subscriptions, tenant) |

Every relation has `subject` (required), `subject_type`, `object` (required), `object_type`, plus its attributes:

| Field | Type | Meaning |
|---|---|---|
| `subject` | string | Who / what holds the relation |
| `subject_type` | enum | `host`, `identity`, `group`, `other` |
| `object` | string | What it relates to |
| `object_type` | enum | as `subject_type` |
| `tier_zero` | bool | The object (or role, group) is Tier Zero / privileged |
| `direct` | bool | Direct membership, not only through a nested group |
| `assignment` | enum: `active`, `eligible` | Entra PIM assignment (default active) |
| `target_kind` | string | The kind of object (`app`, `serviceprincipal`, `group`, `managementgroup`, `subscription`, ...) |
| `right` | string | The relation as the source names it (`Owns`, `Owner`, `UserAccessAdministrator`) |

Not in v1: ADCS template findings (`adcs_vulnerable_template`), trusts, GPO links, session data.
