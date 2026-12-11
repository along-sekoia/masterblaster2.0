# MasterBlaster identity schema (v1)

Every identity source (Microsoft Entra ID, Office 365, Okta, Google Workspace, Duo, or anything else) is normalized
into the records below **before** MasterBlaster aggregates anything. Profiles, baselines ("typical" countries,
clients, applications), MFA posture, risk, alerts and the context sent to the SIEM read only these fields, never a
vendor field. Supporting a new source therefore means filling these fields, nothing else.

- **Machine-readable definition:** [`masterblaster/schema/identity.yml`](../masterblaster/schema/identity.yml) (this page
  follows it; `tests/test_identity_mapping.py` fails if a field is missing here).
- **Validation:** `masterblaster.normalization.schema.validate(kind, record)`.
- **How sources fill it:** [ADDING_A_SOURCE.md](ADDING_A_SOURCE.md).
- **Host / endpoint records** (processes, network connections, log-ons) are the same schema's other half:
  [HOST_SCHEMA.md](HOST_SCHEMA.md).

## Principles

1. **Unknown is not false.** A source that cannot tell leaves the field empty (null). Office 365 audit sign-ins
   carry no device: `device_name` is unknown, not "no device". Calculations count only the sources that report a
   field (see "Coverage").
2. **Vendor-neutral values.** Countries are ISO 3166-1 alpha-2 (`FR`, not `France`), booleans are booleans, enums
   use the values listed here. Mappings translate vendor values; nothing downstream ever sees them.
3. **One identity, many sources.** `identity` is the value the source knows the person by (email/UPN preferred).
   MasterBlaster resolves it to one identity across sources through its alias table, so a person seen in Entra
   and Okta is one person with two platforms.
4. **Roles decide what is counted.** Each field has a role:
   - `dimension`: grouped and counted per identity (what is "typical": countries, clients, applications, devices);
   - `detail`: carried, not aggregated.
   SIEM translators group only by dimensions, which keeps summary queries small whatever the volume.
5. **Per-event details stay in the SIEM.** MasterBlaster keeps what it aggregates or tracks as a change, not a copy
   of each sign-in. The MFA, conditional access, protocol and address of individual sign-ins are read in the SIEM
   (removed from the schema on 2026-11-22, with the per-identity "latest sign-in" snapshot that held them).

## Records

### `sign_in`

One authentication of an identity to an identity provider or an application.

| Field | Type | Required | Role | Stored in | Meaning |
|---|---|---|---|---|---|
| `identity` | string | yes | dimension | identity, alias | Who: email or UPN preferred; else username or object id |
| `identity_type` | enum: identity types | | dimension | alias | Kind of identity value; derived from the value when the source does not say |
| `display_name` | string | | dimension | identity | Person or account display name |
| `platform` | enum: platforms | yes | dimension | identity_platform_seen | Identity provider that authenticated |
| `sign_in_type` | enum: `interactive`, `non_interactive`, `service_principal`, `managed_identity` | | dimension | | Who drove it: a person, a token refresh, a workload |
| `timestamp` | timestamp | yes | dimension | first / last seen | When (UTC, ISO 8601) |
| `country` | country | | dimension | identity_asn_seen | ISO 3166-1 alpha-2 country of the source address |
| `asn` | string | | dimension | identity_asn_seen | Autonomous system of the source address |
| `asn_type` | enum: `isp`, `hosting`, `mobile`, `business`, `education`, `government`, `unknown` | | dimension | identity_asn_seen | Kind of network |
| `user_agent` | string | | dimension | identity_ua_seen | Raw user agent (family / major version derived) |
| `app_id` | string | | dimension | identity_app_seen | Application signed in to (id) |
| `app_name` | string | | dimension | identity_app_seen | Application signed in to (name) |
| `device_id` | string | | dimension | identity_device_seen | Registered device id |
| `device_name` | string | | dimension | host_user_seen | Device host name (links the identity to a host) |

### `auth_method`

An identity used (or registered) an authentication method outside a counted sign-in, e.g. Okta's
`user.authentication.auth_via_mfa` verification that follows a session start. Counting it as a sign-in would count
the same login twice.

| Field | Type | Required | Role | Stored in | Meaning |
|---|---|---|---|---|---|
| `identity` | string | yes | dimension | identity, alias | Who |
| `identity_type` | enum: identity types | | dimension | alias | Kind of identity value (derived when absent) |
| `method` | string | yes | dimension | identity_authmethod | Factor: push, totp, sms, voice, fido2, password, ... (lower case) |
| `strength` | enum: MFA strengths | | dimension | identity_authmethod | Strength of the method (default `adequate`) |
| `timestamp` | timestamp | yes | dimension | first / last seen | When |

### `risk`

An identity-protection risk detection about an identity (Entra ID Protection, Okta risk scoring, Google account
warnings, ...).

| Field | Type | Required | Role | Stored in | Meaning |
|---|---|---|---|---|---|
| `identity` | string | yes | dimension | identity, alias | Who |
| `risk_type` | string | yes | dimension | identity_risk | Detection kind (impossibleTravel, leakedCredentials, suspicious_login, ...) |
| `level` | enum: risk levels | | dimension | identity_risk | Severity as the source rates it |
| `state` | string | | dimension | identity_risk | atRisk, confirmedCompromised, remediated, dismissed, confirmedSafe, ... (`atRisk` / `confirmedCompromised` = open) |
| `detail` | string | | dimension | identity_risk | Source's detail text |
| `timing` | enum: `realtime`, `offline` | | dimension | identity_risk | When the source detected it |
| `ip_address` | ip | | dimension | identity_risk | Address involved |
| `country` | country | | dimension | identity_risk | ISO 3166-1 alpha-2 |
| `timestamp` | timestamp | yes | dimension | first / last seen | When |

### Directory changes: read event by event

The records above are activity: high volume, grouped and counted by the SIEM (`collect: summary`). The two below are
a **change log** (`collect: events`): every event matters, so they are read one by one, still checked against the
SIEM's own count of the window. They are collected by the `directory_change` stream.

### `group_membership`

An identity was added to or removed from a group (directory audit log). It is the real-time trail of who changed
which membership. BloodHound's membership snapshot remains the posture source of truth and the source of membership
alerts.

| Field | Type | Required | Role | Stored in | Meaning |
|---|---|---|---|---|---|
| `identity` | string | yes | dimension | identity, alias | The member added or removed |
| `identity_type` | enum: identity types | | dimension | alias | Kind of identity value (derived when absent) |
| `group_id` | string | | dimension | identity_group_change | Group object id |
| `group_name` | string | | dimension | identity_group_change | Group display name |
| `change` | enum: `added`, `removed` | yes | dimension | identity_group_change | What happened |
| `actor` | string | | dimension | identity_group_change | Who made the change |
| `timestamp` | timestamp | yes | dimension | first / last seen | When |

### `app_consent`

An identity granted an application permissions (OAuth consent). Stored in the grants table
(`oauth_grant`): the newest grant's permissions, consent type and grantor win; the grantor shows "granted app
consent".

| Field | Type | Required | Role | Stored in | Meaning |
|---|---|---|---|---|---|
| `identity` | string | yes | dimension | identity, alias | Who consented |
| `identity_type` | enum: identity types | | dimension | alias | Kind of identity value (derived when absent) |
| `app_id` | string | yes | dimension | oauth_grant | Application (client) id, else its service principal id |
| `app_name` | string | | dimension | | Application name |
| `service_principal_id` | string | | dimension | oauth_grant | The application's service principal in the tenant |
| `permissions` | string | | dimension | oauth_grant | Granted permissions, space separated (Mail.Read offline_access) |
| `admin_consent` | bool | | dimension | oauth_grant | Granted for every user of the tenant (admin consent) rather than for one |
| `app_only` | bool | | dimension | | Application permissions (no signed-in user) |
| `timestamp` | timestamp | yes | dimension | first / last seen | When |

### `account_change`

An account was created, deleted, updated, enabled or disabled, or its password changed or reset (directory audit
log). Only the **names** of the changed properties are kept, never their values (they can be personal data, e.g.
a phone number); the account's enabled state is kept when the change reports it, and the identity page flags an
account whose newest reported state is disabled.

| Field | Type | Required | Role | Stored in | Meaning |
|---|---|---|---|---|---|
| `identity` | string | yes | dimension | identity, alias | The account changed |
| `identity_type` | enum: identity types | | dimension | alias | Kind of identity value (derived when absent) |
| `change` | enum: `created`, `deleted`, `updated`, `password_changed`, `password_reset`, `enabled`, `disabled` | yes | dimension | identity_account_change | What happened |
| `properties` | string | | dimension | identity_account_change | Names of the properties changed, comma separated (PhoneNumber,Department) |
| `account_enabled` | bool | | dimension | identity_account_change | Enabled state after the change, when reported |
| `actor` | string | | dimension | identity_account_change | Who made the change |
| `timestamp` | timestamp | yes | dimension | first / last seen | When |

## Value lists

| List | Values |
|---|---|
| identity types | `email`, `upn`, `sam`, `domain_sam`, `sid`, `entra_object_id`, `object_id` |
| platforms | `entra_id`, `okta`, `google_workspace`, `duo`, `other` |
| MFA strengths | `phishing_resistant` (FIDO2, Windows Hello, certificate), `adequate` (authenticator app, TOTP, push), `weak` (SMS, voice, email) |
| risk levels | `none`, `low`, `medium`, `high` |

A new platform is added to `platforms` in the schema file when its first mapping lands.

## Posting records directly

A source with no mapping can send records already in this schema to any SIEM ingest whose parser keeps the fields.
MasterBlaster reads them through its built-in `masterblaster` source, generated from the schema itself:

```json
{"timestamp": "2026-11-22T10:15:00Z",
 "masterblaster.identity.record": "sign_in",
 "masterblaster.identity.sign_in.identity": "jane.doe@example.com",
 "masterblaster.identity.sign_in.platform": "other",
 "masterblaster.identity.sign_in.country": "FR",
 "masterblaster.identity.sign_in.app_name": "Payroll"}
```

`masterblaster.identity.record` is `sign_in`, `auth_method`, `risk`, `group_membership`, `app_consent` or
`account_change`; every other field is
`masterblaster.identity.<record>.<field>` with the names above. On Sekoia this needs an intake whose format keeps
those fields (a custom format generated from this schema). Creating it is a write to the platform and is gated like
every other one.

## Coverage

What each mapped source can report today (`●` known, `○` unknown, `◐` partly or draft):

| Field | Entra ID | Office 365 | Okta (draft) | Google Workspace (draft) | Duo (draft) |
|---|---|---|---|---|---|
| identity, display name | ● | ● | ● | ◐ (no display name) | ◐ (no display name) |
| country | ● | ● | ● (name → ISO) | ◐ (only if the SIEM geolocates) | ● (name → ISO) |
| ASN | ○ | ○ | ● | ○ | ○ |
| user agent | ● | ● | ● | ○ (not in Google reports) | ○ (browser name only) |
| application | ● | ● | ● (SSO target) | ○ | ○ (not mapped by Sekoia) |
| device | ● | ○ | ○ | ○ | ● |
| MFA methods used (`auth_method`) | ○ | ○ | ◐ (factor verifications) | ○ | ○ |
| risk | ● (ID Protection) | ○ | ◐ (Okta risk level) | ◐ (account warnings) | ○ |
| group membership changes | ◐ (AuditLogs; generated data only) | ◐ (audit record type 8; generated data only) | ○ | ○ | ○ |
| application consents | ○ | ◐ (audit record type 8; generated data only) | ○ | ○ | ○ |
| account changes | ◐ (AuditLogs: created, password changed, ...; generated data only) | ◐ (Update user, ...; generated data only) | ○ | ○ | ○ |

## Versioning

The schema has a `version`. Adding an optional field or a value is backward compatible (same version). Renaming,
removing or changing the meaning of a field is a new version, with the mappings updated in the same change.
Not in v1 because no calculation uses them yet: sign-in outcome and failure reason, session id, token type, values of
changed account properties.
