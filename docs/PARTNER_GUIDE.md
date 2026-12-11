# MasterBlaster for MSP partners

When an alert fires on one of your customers, the SOC needs to know at once: if this account or host is compromised,
what else falls, and does it matter? MasterBlaster works that out ahead of time and keeps it in the SOC's SIEM, so
the analyst and the SOC's AI agent get the answer from one search, not from a slow round of lookups on every alert.

The machine side (who logs on where, what can control what) MasterBlaster sees by itself. What it cannot see is what
matters to your customer's business: which server runs payroll, who the IT admins are, which access is normal,
who is travelling this week. That is what you add. The better you curate, the more accurately alerts on your customers
are judged, and the faster the real ones stand out. The SOC sees all customers; you see only yours.

## Getting in
Your SOC creates your partner account and a first **partner admin**. Partner admins add their own colleagues under
*Team* → *Add a person* (roles: partner viewer, editor, admin). Sign in at the address your SOC gives you.

## What to curate, per customer
Choose the customer from the first breadcrumb in the top bar (or press Ctrl+K); it stays selected until you
switch, and `/` lists all your customers. Then use the left menu. *Overview* shows coverage and the next best actions.

![Customer switcher](images/customer-switcher.png)
*The customer switcher, opened from the first breadcrumb or with Ctrl+K.*

![Customer overview](images/overview.png)
*A customer's overview: coverage, crown jewels, and the next best actions, each naming the hosts or accounts to look at.*

1. **Labels** on hosts, identities and applications (*Assets → Hosts / Identities / Applications*;
   lists open on *Needs attention*, *Unlabelled* shows what is left; on a host or account page use *Edit labels*):
   - criticality: `tier0` (domain controllers, identity infrastructure), `critical`, `high`, `standard`, `low`;
   - host role (domain controller, server, workstation, scanner, …), identity type (IT admin, executive / VIP,
     service account, break-glass, MSP technician, vendor, contractor), application trust (approved / prohibited);
   - sensitivity (regulated PII, payment, health, financial, confidential), owners, department, notes.
   Setting `tier0` / `critical`, marking a break-glass account, or deleting an expected-access rule goes to the SOC
   for approval first; other changes in the same save apply at once. Follow your requests under *Signals → Approvals*.

   ![Edit labels](images/labels-sheet.png)
   *Edit labels on a host page.*

2. **Expected access** (*Business context → Expected access*): who may access what, how, and why. For example "IT admins → servers
   via remote interactive: they administer the servers". Write the reason for an analyst: the SOC and the AI agent
   read it. Access a rule covers is shown as expected; access no rule covers stands out.

   ![Expected access](images/expected-access.png)
   *Expected-access rules: who may log on to what, how, and why.*

3. **Time-bound context** (*Business context → Time-bound context*): maintenance windows, travel (who, which countries, until when),
   change projects, open cases, notes. They apply only inside their window.

   ![Time-bound context](images/time-bound-context.png)
   *Time-bound context: a maintenance window, travel and a note, each with its window.*

Hosts and accounts appear by themselves once telemetry flows; you can also add them by hand.

## What you see in return
- **Each host / account page**: *What to know* (what nobody explained first), *Who logs on here* / *Where it logs
  on* (each logon expected or not covered), *What happened* (changes, alerts, label requests), *If it is compromised*
  (blast radius) and *Declared and observed, side by side*. The side column shows what is declared, active context,
  open alerts, who can control it in the directory, groups and other names.
- **Posture changes** (*Signals → Posture changes*): new admins, new controllers of critical assets, new Global Administrators, and so on,
  judged against what you curated.
- **Alerts** (*Signals → Alerts*): the customer's recent SIEM alerts, each read against your business context.
- **Directory groups** (*Assets*): groups from the directory and their members.

![An account page](images/identity-page.png)
*An IT admin's page: where it logs on, which log-ons no rule covers, and what it could reach.*

![Posture changes](images/posture-changes.png)
*Posture changes from BloodHound, judged against business context.*

## Good practice
- Start with the crown jewels: label domain controllers, backups, finance and HR systems, executives and admin
  accounts first.
- Prefer rules on identity types and asset roles over individual names: they keep working as people change.
- Close context items when they end early; keep reasons short and factual.
- Unexpected does not mean malicious. It means "nobody told us": add a rule if it is legitimate.

## API
Curation (labels, rules, context, approvals), entities, posture changes, alerts and groups are in the REST API
(`/api/docs`); the overview, coverage and *Needs attention* summaries are web-only. Create a personal token under
*API tokens* (bottom of the menu); it has exactly your access.
