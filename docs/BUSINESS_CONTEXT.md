# Business Context (Phase 3)

What MSP partners and the SOC curate, on top of the entities from the core spine. The vocabulary itself is in
[BUSINESS_VOCABULARY.md](BUSINESS_VOCABULARY.md) and as code in `masterblaster/business/vocabulary.py`; the database
refuses values outside it (CHECK constraints).

## What can be curated
| Object | Table | Notes |
|---|---|---|
| Labels on a host, identity or application | `entity_label` | criticality, asset role, identity type, app trust, sensitivity, owners, department, notes. One row per entity, `version` bumps on every real change. |
| Expected access | `access_rule` | WHO (identity type, identity, group) may access WHAT (asset role, criticality, host, application), optionally HOW (logon types) and WHEN (window). A reason is mandatory: analysts and the AI agent see it. Deletion is soft. |
| Time-bound context | `context_item` | maintenance window, travel, change project, open case, general note. State is computed: scheduled / active / expired / closed. |
| Pending SOC decisions | `change_request` | see approvals. |

All four tables are scoped and row-secured (FORCE RLS), like the entity tables. Every change writes `audit_log`.

**Effective criticality** = the stricter of the curated criticality and the identity type's floor (`it_admin` →
high, `executive_vip` → critical, `break_glass` → tier0); default `standard`.

## Approvals
A **partner** change takes effect only after a SOC `editor` or `admin` approves it when it sets criticality to
`tier0`/`critical`, sets identity type `break_glass`, or deletes an expected-access rule. Other fields in the same
save apply at once. A newer request for the same entity supersedes an older pending one. SOC users' own changes
apply immediately. Approving applies the change as "<requester> (approved by <SOC user>)".

![Approvals](images/approvals.png)
*A partner's criticality change waiting for the SOC.*

## Web UI and REST API
- UI: `https://localhost:9443`. A left menu of areas for the selected customer: *Overview*; *Assets* (Hosts,
  Identities, Applications, Directory groups); *Business context* (Expected access, Time-bound context); *Signals*
  (Alerts, Posture changes, Approvals). Pick the customer from the first breadcrumb of the top bar (Ctrl+K); `/` lists
  all customers with their coverage. Lists open on *Needs attention* (each row says why). Host and identity pages
  lead with *What to know*, then who logs on, a timeline, the blast radius and declared vs observed; labels are edited
  with *Edit labels*. At the bottom of the menu: *Publishing & sources* and *Operations* (SOC admins) or *Team*
  (partner admins), *API tokens*, and the account menu (API docs, sign out). While a tenant allows platform writes,
  the top bar shows *Live writes on*.

  ![All customers](images/customers.png)
  *The customer list (`/`) for a SOC user: coverage, telemetry and publishing per customer.*

  ![Collapsed menu](images/menu-collapsed.png)
  *The menu collapses to icons; the choice is remembered.*

- REST: `/api/v1/...`, documented at `/api/docs`. **Bearer tokens only** (create them under *API tokens*; stored as
  SHA-256, shown once, revocable). A token has exactly its user's access.
- Every request opens its session with `session_for`, so row-level security follows the user. Administration
  objects (tenants, partners, users, tokens) are not customer rows: those endpoints use a system session and check
  authorisation in code first (`core/admin.py`, `core/tokens.py`).
- Sessions: signed cookie (`mb2_session`, 12 h, `Secure` behind HTTPS), invalidated when the user's password or role
  changes. Every UI form carries a CSRF token.
- Roles: SOC `viewer`/`editor`/`admin` see every customer; `partner_viewer`/`partner_editor`/`partner_admin` see only
  their partner's customers. SOC admins manage tenants, partners, customer assignment and all users;
  partner admins manage their own partner's users.
- **Adding a tenant** takes the SIEM type, its API endpoint and an API key. MasterBlaster checks them with a read,
  discovers the customers (Sekoia: the MSSP parent community and its sub-communities; Elastic: every customer-field
  value in the telemetry) and lists them at once. Other settings are optional under "Advanced". New connections start
  with **platform writes off**; "Sync customers" re-reads the customer list later (a read).
  Sending is described in [PUBLISHING.md](PUBLISHING.md).

First SOC admin:
```bash
docker compose run --rm api python -m masterblaster.cli create-admin --email soc-admin@example.com
```
(password from `MB_ADMIN_PASSWORD` or prompted; never a command-line argument)

## Import
Imports a business-context CSV export (clients, applications, users, systems, notes) into one tenant's customers:
```bash
docker compose run --rm -v "$PWD/import:/import:ro" api python -m masterblaster.cli import \
  --tenant "<connection name>" --file /import/context.csv [--map /import/map.csv] [--apply]
```
or under *Operations → Import*. **Dry run by default**: the import runs in a transaction that
is rolled back, so the report is exactly what `--apply` would do.

- Clients match customers by name (case-insensitive) or by a mapping to the customer's external id: with `--map`, a
  CSV with columns `client,external_id`; in the UI, one line per client: `client name = customer external id`. Unmatched
  clients are listed and skipped.
- applications → application + trust; users → identity + identity type; systems → host + asset role (+ `tier0` for
  DCs); `IP` systems and IVS addresses → known addresses; important / misc notes → `general_note`; case notes →
  `open_case` (closed when inactive at the source). Deleted or dismissed records are skipped. System values that are
  only a description ("Exchange Server") are reported, not guessed.
- Idempotent: entities are upserted, notes are keyed by a stable `source_ref` per source record, addresses de-duplicated, and labels
  are only **filled when empty**, so a re-import never overwrites what was curated since.
