"""Guidance for SIEM AI agents (Sekoia Roy, Elastic AI Assistant) and analysts: how to find and read MasterBlaster
context. SIEM-neutral; query snippets are rendered by each connector's query syntax (``render``).

Evolved from the earlier Roy instructions and runbook block (proven in a live tenant), extended to every 2.0 record
type: labels, expected-access rules, time-bound context, known addresses, profiles with the judged blast radius,
and posture changes. Precomputed context means the agent needs only plain searches: the SIEM never calls back.
"""
from __future__ import annotations

from collections.abc import Callable

NS = "masterblaster.context"
DATASET = {"field": "event.dataset", "op": "eq", "value": "masterblaster.context"}
BLOCK_START = "<!-- masterblaster-context:start -->"
BLOCK_END = "<!-- masterblaster-context:end -->"
GUIDANCE_VERSION = 1

Render = Callable[[list[dict]], str]


def _q(render: Render, *conditions: dict) -> str:
    return render([DATASET, *conditions])


def _eq(field: str, value) -> dict:
    return {"field": field, "op": "eq", "value": value}


def instructions(render: Render, *, provider: str = "the SOC", lookback_days: int = 30) -> str:
    """Tenant-level agent instructions (Roy "Instructions", Elastic AI Assistant system prompt / knowledge)."""
    any_entity = _q(render, _eq(f"{NS}.match_keys", "<value in lowercase>"))
    digest = _q(render, _eq(f"{NS}.type", "digest"))
    asset = _q(render, _eq(f"{NS}.type", "asset_profile"), _eq(f"{NS}.match_keys", "<hostname or IP>"))
    identity = _q(render, _eq(f"{NS}.type", "identity_profile"), _eq(f"{NS}.match_keys", "<username>"))
    posture = _q(render, _eq(f"{NS}.type", "posture_change"), _eq(f"{NS}.match_keys", "<entity>"))
    return f"""## MasterBlaster customer context (always check)

{provider} sends customer-specific business context and machine-derived context into each customer's data as
events with `event.dataset:"masterblaster.context"`. It is precomputed: search it, never guess it. Before reaching a
verdict, search it for every entity in the alert (last {lookback_days} days, this customer only).

**How to search**
- Any entity, one query (each username, also the part before `@` and after `\\`; process or executable name;
  hostname, short and full; IP; hash; case id): `{any_entity}`
- Everything about the customer at once (newest only): `{digest}`
- A host's observed role, exposure and who logs on to it: `{asset}`
- An account's observed behaviour, privilege and where it logs on: `{identity}`
- Recent directory changes (BloodHound / Entra) around an entity: `{posture}`

**How to read the results**
1. Several events can describe the same record. Use only the newest per `{NS}.record_id` (highest
   `{NS}.version`).
2. Only `{NS}.state:"active"` applies. `revoked`, `expired`, `closed` and `scheduled` mean **no exception**:
   investigate as if the entry did not exist.
3. Every record has `{NS}.guidance`: follow it, and quote it when it influenced the verdict.
4. `{NS}.criticality` is the business criticality (`tier0` > `critical` > `high` > `standard` > `low`). It never
   lowers severity; on `tier0` / `critical` assets say so prominently.
5. Expected-access rules (`{NS}.type:"access_rule"`) and profiles mark access as `{NS}.expected:true` with
   `{NS}.expected_reason`. Expected access is a legitimate explanation **only if nothing else is suspicious**
   (unusual parent / child process, unexpected source, known-malicious hash, persistence, lateral movement,
   credential access, data exfiltration). Access **not** covered (`expected:false`, or listed in
   `{NS}.blast.unexpected`) deserves a closer look, never an automatic true positive.
6. Applications: `{NS}.trust:"approved"` can explain activity under the same condition; `"prohibited"` raises
   suspicion and is never benign; `"under_review"` is unknown.
7. Identities: `executive_vip` and `break_glass` never lower severity; `service_account` interactive logons are
   unusual; `it_admin` admin activity is usually expected; `msp_technician` remote management is expected.
8. Scanners (asset role `scanner`, or known address kind `scanner`): scans, enumeration and failed logons from
   them are expected scanner activity.
9. Time-bound context (`{NS}.type:"context"`: maintenance window, travel, change project) explains matching
   activity only inside its window; an open case (`{NS}.subtype:"open_case"`) means: mention the case id
   (`{NS}.case_number`) instead of opening a new one.
10. Blast radius: `{NS}.blast.summary` on a profile says how far a compromise of that host or account reaches
    (observed logons, {lookback_days * 3}-day window; noise such as SYSTEM or scanners excluded). Use it to rank impact.
11. Posture changes (`{NS}.type:"posture_change"`): `{NS}.severity_hint` and `{NS}.expected` are precomputed;
    an unexpected `critical` change on Tier Zero is a possible domain-compromise path.
12. No context found is normal. It is neither suspicious nor reassuring.
"""


def runbook_block(render: Render) -> str:
    """Per-rule runbook section (Sekoia runbooks: Legitimate scenarios / Investigation questions)."""
    any_entity = _q(render, _eq(f"{NS}.match_keys", "<entity in lowercase>"))
    return f"""### MasterBlaster customer context

**Legitimate scenarios**
- The user, host, process or IP is covered by an active MasterBlaster expected-access rule or profile
  (`{NS}.expected:true`, reason in `{NS}.expected_reason`), the application is `approved`, or the source is a
  known scanner, and nothing else in the alert is suspicious.
- An active MasterBlaster maintenance window, travel note or change project covers this activity and time.

**Investigation questions**
- Is any entity of this alert known to MasterBlaster for this customer? Search `{any_entity}` (last 30 days) and
  keep only the newest event per `{NS}.record_id`. What do the active entries' `{NS}.guidance` say?
- What is the business criticality of the host and the account (`{NS}.criticality`), and is the access expected?
- Is the account privileged or the host Tier Zero? What does the profile's `{NS}.blast.summary` say about how far a
  compromise would reach?
- Is an application `prohibited`, a `break_glass` or `executive_vip` account, or an unexpected recent posture change
  (`{NS}.type:"posture_change"`, `{NS}.expected:false`) involved? If so, do not lower the severity.
- Does an open case already cover these entities (`{NS}.subtype:"open_case"`)?
"""


def merge_block(content: str, block: str) -> str:
    """Insert or replace MasterBlaster's managed block; everything else in the runbook is left untouched."""
    import re

    managed = f"{BLOCK_START}\n{block.strip()}\n{BLOCK_END}"
    if BLOCK_START in content and BLOCK_END in content:
        pattern = re.compile(re.escape(BLOCK_START) + r".*?" + re.escape(BLOCK_END), re.S)
        return pattern.sub(lambda _: managed, content, count=1)
    return (content.rstrip() + "\n\n" if content.strip() else "") + managed + "\n"


def remove_block(content: str) -> str:
    import re

    pattern = re.compile(r"\n*" + re.escape(BLOCK_START) + r".*?" + re.escape(BLOCK_END) + r"\n?", re.S)
    return pattern.sub("\n", content).strip() + "\n"
