# MasterBlaster

**Know every account's blast radius before anything happens, and get it for every alert without burning tokens or
setting your SOAR on fire.**

The key question about any account or host is: *if it is compromised, what else falls, and does it matter?*
MasterBlaster answers it **continuously, for every account and host of every customer, before any alert fires**, and
keeps the answer current. That gives two things:

- **Before an incident:** a running picture of exposure. You can see which accounts would do the most damage, which
  access nobody has explained, and which admin rights just appeared, and fix them while it is still cheap.
- **When an alert fires:** the answer is already in the SIEM. An analyst, the SIEM's AI agent (Sekoia's Roy, the
  Elastic AI Assistant) or a playbook does one plain search by entity name and gets a judged answer back, ready to
  use.

## The problem
Most teams only ask about an account's blast radius once something has already gone wrong. Until then, nobody knows
which accounts are the dangerous ones, and the answer is worked out under pressure when the alert fires. An AI agent or SOAR playbook fans out:
log-on history, group memberships, BloodHound attack paths, asset lookups, who owns the host, whether anyone
announced a change. That costs, on every alert:

- **LLM tokens:** the agent runs query after query and reads back raw events to reason over them.
- **SIEM search quota and SOAR API limits:** the same lookups for the same hosts, alert after alert. An alert storm
  multiplies them exactly when the platform is busiest.
- **Time:** the analyst waits for the enrichment to finish.

The answer is still wrong. Raw access data makes every path look equally important: scanners and admin tools reach
everything, so they look like the biggest risk in the network, while the payroll server nobody logs on to looks
harmless. Whether FS01 matters, or whether j.doe is supposed to be there, is not in any log. It sits in spreadsheets,
tickets and people's heads.

## What MasterBlaster does instead
It computes the blast radius **continuously in the background**, judges it against **business context**, and
**pushes the result into the SIEM** as small, precomputed records. Nothing calls back at alert time.

| | **Observed** (machine-derived) | **Declared** (business context) |
|---|---|---|
| Answers | What can this host or account reach, and what does it normally do? | What does it mean to the business, and what access is expected? |
| Comes from | The SIEM's telemetry (EDR log-ons, identity sign-ins, processes, network connections, alerts) and BloodHound (Active Directory and Entra ID) | The SOC and MSP partners, who curate labels, access rules and time-bound notes in the web UI or API |
| For example | who logs on where and how; a server that behaves like a domain controller; 21 accounts that can control FS01 | FS01 is critical and holds payroll data; IT admins may access servers; j.doe is in Spain until Friday |

Together they give a **judged blast radius**:
- what a compromise reaches, weighted by what matters;
- every access path marked *expected* or *unexpected*, with the reason;
- scanners and service noise set aside.

**Before anything happens**, the web UI shows this picture for each customer:
- **Needs attention:** the hosts and accounts to look at first, each with the reason, for example *"privileged,
  labelled a standard user"*, *"looks like a domain controller, not Tier 0"* or *"3 directory changes nobody
  explained"*.
- **Each account and host:** who logs on where, which of those log-ons no rule explains, what it could reach if
  compromised, and who can control it in the directory.
- **Posture changes** as they appear: new admins, new Global Administrators, new control over critical systems,
  judged against business context.

Each fix (a label, an access rule, a removed right) improves the answer the SOC gets at the next alert.

![Hosts list on Needs attention](docs/images/hosts-needs-attention.png)
*Hosts, opened on Needs attention: each row says why it needs a look.*

![A host page](docs/images/host-page.png)
*A domain controller's page: what to know, who logs on and whether a rule covers it, what changed, and what a compromise would reach.*

**When an alert fires**, here is what the analyst, agent or playbook gets from that one search:

> FS01 is a business-critical file server for payroll (business). 6 accounts have logged on, 2 admins, 1 MSP partner
> account (observed); 21 principals can control it (potential).

Each record carries `match_keys` (every name the entity goes by: FQDN, short name, IPs, UPN, `DOMAIN\user`, SID) for
an exact match from alert fields, a precomputed `expected` / `severity_hint`, and plain-language `guidance` the agent
can quote. The agent gets a verdict to quote, not raw events to reason over.

**It stays cheap on its own side too:**
- It reads grouped summaries from the SIEM instead of downloading events (Sekoia: SOL queries checked against the
  SIEM's own counts).
- It asks once per time window for all of a tenant's customers, not once per customer.
- Query windows grow when quiet and shrink when busy.
- It sends a record only when its meaning changed, plus a weekly snapshot that is read back to prove delivery.

**It also:**
- **Sends posture changes to the SIEM.** It compares BloodHound snapshots and reads the directory audit logs, so a
  change such as *"m.smith can now control the domain controller DC01"* reaches the SOC when the right appears, before
  anyone uses it. Each change is judged against business context, and starter SIEM rules alert on the unexpected
  ones. MasterBlaster never raises alerts itself; the SIEM does.
- **Teaches the SIEM's AI agent** to search this context first: tenant instructions, and a block added to the
  runbooks of the detection rules the SOC chooses.

It is built for a managed SOC serving many customers through MSP partners. The SOC sees every customer; each MSP
partner sees and curates only its own.

## Who uses it
| Who | Where | What for |
|---|---|---|
| SOC analysts, the SIEM's AI agent, SOAR playbooks | in the SIEM, on alerts and cases | one search per entity instead of an enrichment fan-out |
| MSP partners | the web UI ([partner guide](docs/PARTNER_GUIDE.md)) | labelling their customers' hosts, people and applications; saying what access is expected; seeing what nobody has explained yet |
| SOC admins | the web UI, *Operations* | connecting SIEM tenants and BloodHound, switching publishing on, watching collection and delivery |
| Tools | the REST API (`/api/docs`) | curation, entities, posture changes and alerts, with personal tokens |

## How it works
```
  SIEM (Sekoia, Elastic)              BloodHound
  telemetry, alerts                   directory state
          │                                 │
          ▼                                 ▼
  ┌───────────────────────────────────────────────────┐
  │ MasterBlaster (per customer)                      │      MSP partners and the SOC
  │  collect ──► judge against business context ◄─────┼───── curate labels, rules, notes
  │                 │                                 │      (web UI, REST API)
  │                 ▼                                 │
  │              publish                              │
  └─────────────────┼─────────────────────────────────┘
                    ▼
  SIEM: masterblaster.context.* events ──► analysts, AI agent, detection rules
```

- **SIEM-agnostic.** All SIEM-specific code sits behind connectors. Sekoia is the focus and runs the pilot; the
  Elastic connector works but is on hold. Adding a SIEM means writing a connector, not changing the core
  ([docs/CONNECTORS.md](docs/CONNECTORS.md)).
- **Per customer, isolated.** Collection, context, judging and publishing all run per customer. PostgreSQL row-level
  security keeps each customer's data apart, so a partner can only reach its own customers.
- **Safe by default.** Anything that writes to a real SIEM is off until a SOC admin turns it on, and is audited.

Stack: Python, FastAPI (web UI and REST API), PostgreSQL 16, a background worker, nginx for TLS, all in Docker
Compose.

## Terminology
MasterBlaster always says **tenant** and **customer**, whatever the SIEM calls them. A **partner** is MasterBlaster's own concept,
not mapped to anything in the SIEM:

| MasterBlaster | Meaning | Sekoia | Elastic |
|---|---|---|---|
| **Tenant** | One SIEM workspace MasterBlaster is connected to; it holds many customers | workspace | a deployment |
| **Customer** | One customer's data, context and publishing | community | a value of the customer field (`organization.id`) |
| **Partner** | The MSP (managed service provider) that runs a customer's IT and that the SOC serves the customer through. Its users see and curate only the customers assigned to it; SOC users see every customer | — | — |

Vendor terms appear only where they name the vendor's own API or UI (for example Sekoia's `community_uuid`). In
directory contexts, "Entra tenant" means the customer's own Microsoft directory, not a MasterBlaster tenant.

## Run it locally
```bash
docker run --rm -v "$PWD:/w" -w /w python:3.12-slim python scripts/init_secrets.py   # creates ./secrets/
docker compose up -d --build
docker compose run --rm api python -m masterblaster.cli create-admin --email <you>
```
Then open **https://localhost:9443** (self-signed certificate). Details, tests and the dev BloodHound and Elastic
stacks: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Status
Piloting on one Sekoia customer since 2026-11-20: context is published, starter rules and runbook blocks are on, and
Roy uses them. The evidence review is pending. Production readiness (phase 8) is paused, and Elastic work is on hold
while the focus is Sekoia. Phases, decisions and what changed since the pilot started:
[docs/ROADMAP.md](docs/ROADMAP.md).

## Documentation
Screenshots in these docs use fictional data (`corp.local`); re-make them with `sh dev/screenshots/run.sh`
([DEVELOPMENT.md](docs/DEVELOPMENT.md)).

**Using it**
- [PARTNER_GUIDE.md](docs/PARTNER_GUIDE.md): for MSP partners, what to curate and what you get back
- [BUSINESS_VOCABULARY.md](docs/BUSINESS_VOCABULARY.md): every label, rule and note type, and what each one changes
- [BUSINESS_CONTEXT.md](docs/BUSINESS_CONTEXT.md): users and roles, approvals, the web UI and REST API, importing context

**Running it**
- [DEVELOPMENT.md](docs/DEVELOPMENT.md): running the stack, secrets, tests, dev tools
- [ROLLOUT.md](docs/ROLLOUT.md): pilot procedure, rollout batches, rollback
- [PUBLISHING.md](docs/PUBLISHING.md): what is sent to the SIEM, when, and the switches that gate it
- [SCHEDULER.md](docs/SCHEDULER.md): the worker's jobs, retries and run history
- [AI_AGENTS.md](docs/AI_AGENTS.md): guidance for Roy and the Elastic AI Assistant, runbooks, pilot evidence

**How it works**
- [PROPOSAL.md](docs/PROPOSAL.md): the original design, and how business context changes the blast radius
- [CORE_MODEL.md](docs/CORE_MODEL.md): tenants, customers, users and access, entities and their names, audit
- [TELEMETRY.md](docs/TELEMETRY.md): collecting from the SIEM, the query catalog, observed access, alerts
- [CORRELATE.md](docs/CORRELATE.md): judging access as expected or not, profiles, starter detection rules
- [POSTURE_CHANGES.md](docs/POSTURE_CHANGES.md): BloodHound and audit-log changes and how they alert

**Extending it**
- [CONNECTORS.md](docs/CONNECTORS.md): the SIEM connector interfaces, Sekoia vs Elastic, adding a SIEM
- [ADDING_A_SOURCE.md](docs/ADDING_A_SOURCE.md): adding an identity provider, an EDR or a directory tool
- Canonical schemas: [identity](docs/IDENTITY_SCHEMA.md), [host](docs/HOST_SCHEMA.md), [alert](docs/ALERT_SCHEMA.md),
  [directory posture](docs/POSTURE_SCHEMA.md)

**Planning**
- [ROADMAP.md](docs/ROADMAP.md): build phases, status, decisions, platform access rules

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
