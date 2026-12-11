# Development

## Decisions (Phase 0)
- **Database:** PostgreSQL 16 · SQLAlchemy 2.0 (asyncio, asyncpg driver) · Alembic migrations · one shared schema with
  `customer_id` on every scoped table and **row-level security** (`mb_customer_allowed(customer_id)` + `FORCE ROW LEVEL SECURITY`).
- **Two database roles:** `masterblaster` owns the schema and is used **only** by the one-shot `migrate` service;
  the API and worker connect as **`masterblaster_app`**, a non-superuser without `BYPASSRLS`, so row-level security
  binds it. (Postgres superusers bypass RLS, so the runtime must never be one.)
- **Secrets (hybrid):** bootstrap secrets are Docker file secrets in `./secrets/` (git-ignored); SIEM credentials and
  per-customer destination keys are stored **encrypted in the database** (`core.secrets.SecretBox`, Fernet with key
  rotation) and managed in the GUI.

## First run
```bash
docker run --rm -v "$PWD:/w" -w /w python:3.12-slim python scripts/init_secrets.py   # creates ./secrets/* (never printed)
docker compose up -d --build
```
- UI/API: **https://localhost:9443** (self-signed; HTTP on 9080 redirects). API docs at `/api/docs`, health at `/healthz`.
- First sign-in: `docker compose run --rm api python -m masterblaster.cli create-admin --email <you>` (see
  [BUSINESS_CONTEXT.md](BUSINESS_CONTEXT.md)). Forgot it? `... masterblaster.cli set-password --email <you>`.
  Other commands: `import` (business-context CSV, [BUSINESS_CONTEXT.md](BUSINESS_CONTEXT.md)) and `demo-telemetry`
  ([TELEMETRY.md](TELEMETRY.md)).
- The browser shows a self-signed certificate (`certgen`); trust `certs/` locally or accept the warning once.
- Services: `db` (internal only), `migrate` (Alembic, one-shot, owner role), `api`, `worker`, `certgen` (one-shot),
  `proxy` (nginx, TLS 1.2/1.3). Ports differ from the legacy context tool (443) so both stacks can run side by side.

| Secret file | Used by |
|---|---|
| `postgres_password` | `db`, `migrate` (schema owner) |
| `app_db_password` | `api`, `worker` (runtime role) and `migrate` (to set it) |
| `app_secret_key` | session signing |
| `encryption_keys` | Fernet keys for DB-stored secrets, one per line, first one encrypts |
| `elastic_password`, `kibana_system_password`, `kibana_encryption_key` | local Elastic test stack |

The `secrets/` folder is owner-only; the files inside are world-readable so the containers' unprivileged users can
read their bind-mounted copies (Compose file secrets keep host permissions).

## Local Elastic test stack
```bash
docker compose --profile elastic up -d
```
Elasticsearch 8.15.3 on `127.0.0.1:9200`, Kibana on `127.0.0.1:5601`, security on (user `elastic`, password in
`secrets/elastic_password`), basic licence. Used for the Elastic connector's contract tests from Phase 2.

## Tests
```bash
docker build --build-arg DEV=1 -t masterblaster2:dev .
docker network create mb2-test
docker run -d --name mb2-testdb --network mb2-test -e POSTGRES_DB=mbtest -e POSTGRES_USER=mbtest \
  -e POSTGRES_PASSWORD=mbtest postgres:16-alpine
docker run --rm --network mb2-test -e MB_TEST_DATABASE_URL=postgresql+asyncpg://mbtest:mbtest@mb2-testdb:5432/mbtest \
  -e MB_APP_DB_PASSWORD=apptest-password masterblaster2:dev sh -c "ruff check . && pytest -q"
```
Without `MB_TEST_DATABASE_URL` the database tests are skipped. CI (`.github/workflows/ci.yml`) runs lint, tests
against Postgres 16, and the secrets scan.

**Live Elastic contract suite** (local stack running with `--profile elastic`). The Elastic connector is on hold: its
tests (marker `elastic`) are skipped unless `MB_TEST_ELASTIC_RESUME=1`.
```bash
docker network connect mb2-test masterblaster2-elasticsearch-1
docker run --rm --network mb2-test -e MB_TEST_ELASTIC_RESUME=1 -e MB_TEST_ELASTIC_URL=http://masterblaster2-elasticsearch-1:9200 \
  -e MB_TEST_ELASTIC_PASSWORD="$(cat secrets/elastic_password)" masterblaster2:dev pytest -q tests/test_elastic_connector.py
```
Each run uses random customer names and deletes its data streams and API keys afterwards.

**Live Sekoia checks — read-only** (writes disabled in the connector; no identifiers in the code):
```bash
docker run --rm -e MB_TEST_SEKOIA_API_KEY=... -e MB_TEST_SEKOIA_REGION=USA1 \
  -e MB_TEST_SEKOIA_CUSTOMER=<approved test community uuid> -e MB_TEST_SEKOIA_SNAPSHOT=<delivered snapshot id> \
  masterblaster2:dev pytest -q -s -m sekoia_live tests/test_sekoia_live.py
```
Calls made: list communities, read formats/intakes/entities, the format parse endpoint (stores nothing), one event
search job. Live Sekoia *writes* (provisioning, publishing) are never run by tests without explicit approval.

Guard rails covered by tests: the runtime DB role cannot bypass RLS; a partner session only sees its customers and
cannot write into others; a session that declares no customer sees nothing; only `masterblaster/connectors/` may import
SIEM-specific code; every connector passes `tests/contract/`.

## Before every push: secrets and customer-data scan
`scripts/scan_repo.py` checks all tracked and staged files for secret patterns and for the terms in
**`.scan-denylist.txt`** — a local, git-ignored list of customer names, partner names, analyst emails, hosts and IPs
(generated from the legacy context database; never commit it). Enable the hook once per clone:
```bash
git config core.hooksPath .githooks
```
The hook blocks the push on any finding and never prints the matched value.

## Adding a SIEM connector
See [CONNECTORS.md](CONNECTORS.md): implement the interfaces in `masterblaster/connectors/<siem>/`, register it in
`connectors/registry.py` (or via the `masterblaster.connectors` entry point), and make it pass `tests/contract/`.

## Local BloodHound CE (Phase 5c)
A dev-only BloodHound CE (SpecterOps images, pinned) on `http://127.0.0.1:8085`, to develop and test the BloodHound
source. Passwords and the API token live in `secrets/` (git-ignored); nothing here is a product dependency.
```bash
# once: generate secrets/bloodhound_{db,neo4j,admin}_password, then write dev/bloodhound/.env with
#   BH_DB_PASSWORD=..., BH_NEO4J_PASSWORD=..., BH_ADMIN_PASSWORD=...  (values from those files)
docker compose -f dev/bloodhound/docker-compose.yml --env-file dev/bloodhound/.env up -d
# sign in as "admin" (UI or POST /api/v2/login), create an API token, store it in
#   secrets/bloodhound_token_id and secrets/bloodhound_token_key
# load SpecterOps' public sample data (PHANTOM.CORP + an Entra tenant) into dev/bloodhound/sample/, then:
docker run --rm --network mb2-bloodhound_default -v "$PWD:/w" -w /w \
  -e BH_TOKEN_ID="$(cat secrets/bloodhound_token_id)" -e BH_TOKEN_KEY="$(cat secrets/bloodhound_token_key)" \
  masterblaster2:dev python dev/bloodhound/load_sample.py dev/bloodhound/sample/*.zip
# live test (the test DB container must also join the BloodHound network):
docker network connect mb2-bloodhound_default mb2-testdb
docker run --rm --network mb2-bloodhound_default -e MB_TEST_DATABASE_URL=... -e MB_APP_DB_PASSWORD=... \
  -e MB_TEST_BH_URL=http://bloodhound:8080 -e MB_TEST_BH_TOKEN_ID=... -e MB_TEST_BH_TOKEN_KEY=... \
  masterblaster2:dev pytest -q -s tests/test_bloodhound_live.py
```
To use the dev BloodHound from the running app, join `api` and `worker` to its network across rebuilds with the
overlay `dev/bloodhound/compose.bloodhound.yml` (in the git-ignored `.env`:
`COMPOSE_FILE=docker-compose.yml:dev/bloodhound/compose.bloodhound.yml`), then connect it to a customer with
`dev/bloodhound/connect_source.py` (runs the first pull as a silent baseline). `dev/bloodhound/purge.py` wipes its
graph (users, tokens and settings stay; it refuses anything but the local instance). Each script's header has the
exact command.

## Screenshots for the docs
`docs/images/` is made from **fictional data only**, never from a real customer:
```bash
docker build --build-arg DEV=1 -t masterblaster2:dev .
sh dev/screenshots/run.sh
```
`run.sh` starts a throwaway Postgres and the app on a private Docker network (`mb2-shots`), fills it with
`dev/screenshots/seed.py`, captures the pages with `dev/screenshots/capture.py` in Microsoft's Playwright image, and
then removes everything. The real stack and its database are not touched. The seed runs the bundled demo telemetry
(`corp.local`, shifted to end now) through the real collector, then adds labels, rules, time-bound context, a
partner request and two BloodHound snapshots through the real services; passwords and keys are generated per run.
Re-run it after a UI change, and look at the images before committing them. To add a page, add a `shot(...)` to
`capture.py` (and seed what it needs).

## Demo data (local only)
`dev/dummydata/` builds a realistic demo customer: `build_roster.py` reads active endpoints and users from the SIEM
(read only) into `roster.json`; `relabel_bloodhound.py` renames the public BloodHound sample to those names so the
graph joins the telemetry; `seed_context.py` seeds labels, applications, expected access and time-bound context from
`scenario.json` (writes only to the local database; `--fill` labels what nobody curated). Their inputs and outputs
are git-ignored. Each script's header has the exact command.
