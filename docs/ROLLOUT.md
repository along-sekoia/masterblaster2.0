# Pilot and rollout plan

Every step marked **(write)** changes a SIEM and needs explicit approval at the time, per the platform access rules
in [ROADMAP.md](ROADMAP.md). Everything else is local or read-only.

## 1. Pilot: one customer per SIEM
### Sekoia (proposed: the existing pilot customer)
1. Format: bring the MasterBlaster format up to the current schema (v4; the publishing plan lists `format_update` when it is behind) **(write)**; check a parse preview.
2. Connection: platform writes on, sending on for the Sekoia connection **(write, by switching on)**.
3. Customer: publishing on; provision (intake exists already: plan should report ready) **(write if anything is
   missing)**; turn telemetry collection on (read only).
4. Wait for the first snapshot; readiness must show "verified".
5. Roy: paste the Instructions into the **pilot community's** agent settings (not workspace-wide), and turn Roy on
   for that community (Sekoia settings).
6. Runbooks: add the MasterBlaster block to the 5 starter rules and up to 10 high-volume rules that fire for this
   customer **(write)**.
7. Detection rules: apply the starter rules **(write)**.
8. Run 2 weeks. Weekly: collect evidence; read 10 Roy verdicts by hand (did it search MasterBlaster? did it quote
   guidance? was the verdict right?).

### Elastic
Same steps on the Elastic connection; the AI Assistant needs an Enterprise licence (or trial) and an LLM connector.
Evidence is reviewed by hand in AI Assistant conversations.

## 2. Pilot exit criteria (to approve)
- [ ] Readiness all green for 14 consecutive days (snapshots verified weekly, no stuck deliveries).
- [ ] ≥ 70 % of Roy verdicts on the pilot customer's alerts cite MasterBlaster context when it exists for an entity.
- [ ] Zero verdicts that wrongly closed a true positive because of MasterBlaster context (manual review of every
      false-positive verdict citing it).
- [ ] At least one alert where MasterBlaster context changed the outcome or priority (documented).
- [ ] Posture-change rules: every alert reviewed; no alert flood (fewer than 5 per week per customer unless real).
- [ ] Partner curated their customer through the UI (labels, at least 3 expected-access rules) without SOC help.

## 3. Rollout in batches
| Batch | Customers | Gate to next batch |
|---|---|---|
| 0 | the pilot customer | exit criteria above |
| 1 | 5 customers of one partner that already curates in the legacy tool | 1 week green readiness, import reviewed |
| 2 | 25 customers (2–3 partners) | delivery verified weekly, no SIEM ingestion issues, partner feedback |
| 3 | the rest, ~50 per week | load: the outbox drains within minutes of each publish run (Operations → Schedule, run history); Sekoia search jobs within limits |

Per customer: import from the legacy tool (dry run → apply), publishing on, provision **(write)**, collection on, runbooks on the
customer's top rules **(write)**, Roy instructions at community or workspace level once batch 2 passes.

## 4. Rollback
- Stop sending: the connection's *Sending* switch (instant, no SIEM change). Per customer: publishing off.
- Runbooks: switch the rule off under *Operations → Tenants → AI agents* (removes only the MasterBlaster block, everything outside it is kept); the previous text is in the audit log.
- Detection rules: disable in the SIEM.
- Roy: remove the instructions paragraph.
- Data already in the SIEM ages out with its retention; revokes are not needed for correctness (state is in every
  event).

## 5. Retire the legacy context tool (Phase 8)
After 30 days of batch 3 with MasterBlaster as the source of truth and the legacy tool read-only, export it one last time,
archive it, and switch the legacy browser extension's users to MasterBlaster.
