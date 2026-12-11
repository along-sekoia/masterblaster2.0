"""Page-shaping helpers for the web UI: they only rearrange what the services already return, never query.

``entity_ledger`` lines up what a partner DECLARED about a host or identity (business context) against what
telemetry and the directory OBSERVED (machine derived), facet by facet, and says whether the two fit.
``reach_buckets`` groups a blast radius by business criticality.
"""
from __future__ import annotations

from typing import Any

MATCH, GAP, DECLARED, OBSERVED, NONE = "match", "gap", "declared", "observed", "none"
FIT_TEXT = {MATCH: "Matches", GAP: "Gap", DECLARED: "Declared only", OBSERVED: "Observed only", NONE: "Nothing yet"}
LOW = ("standard", "low")
_CRIT = ("tier0", "critical", "high", "standard", "low")


def _h(value: str | None) -> str:
    return (value or "").replace("_", " ")


def _line(facet: str, declared: str | None, observed: str | None, fit: str, note: str | None = None,
          link: str | None = None) -> dict[str, Any]:
    return {"facet": facet, "declared": declared, "observed": observed, "fit": fit, "fit_text": FIT_TEXT[fit],
            "note": note, "link": link}


def _presence(declared: str | None, observed: str | None) -> str:
    if declared and observed:
        return MATCH
    return DECLARED if declared else OBSERVED if observed else NONE


def _crit_fit(signals: list[str], criticality: str, labelled: str | None) -> str:
    """Importance or privilege seen, but labelled standard / low: a gap. Seen and labelled higher: a match."""
    if signals:
        return GAP if criticality in LOW else MATCH
    return DECLARED if labelled else NONE


def _access(rows: list[dict], noun: str, declared_text: str) -> dict[str, Any] | None:
    counted = [r for r in rows if not r.get("excluded")]
    if not counted:
        return None
    gaps = [r for r in counted if not r.get("expected")]
    fit = GAP if gaps else MATCH
    names = ", ".join(r.get("host") or r.get("account") or "" for r in gaps[:4])
    observed = f"{len(counted)} {noun}{'s' if len(counted) != 1 else ''} in the window"
    if gaps:
        observed += f"; not covered: {names}{' …' if len(gaps) > 4 else ''}"
    return _line("Who logs on where", declared_text, observed, fit,
                 note=f"{len(counted) - len(gaps)} of {len(counted)} covered")


def entity_ledger(entity_type: str, criticality: str, label: Any, observed: dict | None,
                  posture: dict | None) -> list[dict[str, Any]]:
    if entity_type not in ("host", "identity"):
        return []
    lines: list[dict[str, Any]] = []
    known = bool(observed and observed.get("known"))
    groups = (posture or {}).get("groups") or []
    priv_groups = [g["name"] for g in groups if g.get("privileged")]
    labelled_crit = getattr(label, "criticality", None)
    declared_crit = f"{_h(criticality)}" + ("" if labelled_crit else " (default, not labelled)")

    if entity_type == "host":
        components = (observed or {}).get("importance", {}).get("components") or [] if known else []
        signals = [_h(c) for c in components] + (["member of " + ", ".join(priv_groups[:3])] if priv_groups else [])
        obs = "; ".join(signals) if signals else ("no importance signals" if known else None)
        fit = _crit_fit(signals, criticality, labelled_crit)
        lines.append(_line("Criticality", declared_crit, obs, fit,
                           note="telemetry suggests it matters more" if fit == GAP else None))

        role = getattr(label, "asset_role", None)
        derived = (observed or {}).get("derived_role") if known else None
        derived = None if derived in (None, "", "unknown") else derived
        if role and derived:
            same = role == derived or (role == "server" and derived not in ("workstation", "dev"))
            fit = MATCH if same else GAP
        else:
            fit = _presence(role, derived)
        lines.append(_line("Role", _h(role) or None, (observed or {}).get("role_label") if derived else None, fit))

        if known:
            exposure = (observed or {}).get("exposure")
            lines.append(_line("Exposure", None, _h(exposure), GAP if exposure == "public" and criticality in LOW
                               else OBSERVED, note="public and not labelled important" if exposure == "public"
                               and criticality in LOW else None))
            access = _access((observed or {}).get("accounts") or [], "account",
                             "expected-access rules and identity labels")
            if access:
                lines.append(access)
    else:
        assigned = (observed or {}).get("assigned") or {} if known else {}
        signals = (["privileged directory role"] if assigned.get("privileged") else []) + (
            ["PIM eligible"] if assigned.get("pim_eligible") else []) + (
            ["member of " + ", ".join(priv_groups[:3])] if priv_groups else [])
        seen = known or bool((posture or {}).get("known"))
        obs = "; ".join(signals) if signals else ("no privilege observed" if seen else None)
        fit = _crit_fit(signals, criticality, labelled_crit)
        lines.append(_line("Privilege and criticality", declared_crit, obs, fit,
                           note="privileged but labelled " + criticality if fit == GAP else None))

        itype = getattr(label, "identity_type", None)
        hint = "privileged: acts like an administrator" if signals else None
        if itype and signals:
            fit = GAP if itype == "standard_user" else MATCH
        else:
            fit = _presence(itype, hint)
        lines.append(_line("Type", _h(itype) or None, hint, fit,
                           note="privileged, no identity type yet" if signals and not itype else
                           "labelled a standard user" if fit == GAP else None))

        if known:
            access = _access((observed or {}).get("hosts") or [], "host", "expected-access rules and host labels")
            if access:
                lines.append(access)
            o = (observed or {}).get("observed") or {}
            if o.get("countries"):
                lines.append(_line("Signs in from", None, ", ".join(f"{c['value']} {c['pct']}%" for c in
                                                                     o["countries"][:4]), OBSERVED,
                                   note="travel is time-bound context on the customer"))
            mfa = ((observed or {}).get("mfa") or {}).get("registered") or []
            legacy = [u for u in o.get("user_agents") or [] if u.get("non_browser_or_legacy")]
            auth = ", ".join(_h(m["method"]) for m in mfa) or "no method seen"
            if legacy:
                auth += f"; {len(legacy)} scripting or legacy client(s)"
            lines.append(_line("Authentication", None, auth, OBSERVED))
    return lines


def ledger_score(lines: list[dict]) -> dict[str, int]:
    judged = [x for x in lines if x["fit"] in (MATCH, GAP)]
    return {"match": sum(1 for x in judged if x["fit"] == MATCH), "gap": sum(1 for x in judged if x["fit"] == GAP),
            "judged": len(judged), "total": len(lines)}


def entity_timeline(requests: list, posture: dict | None, observed: dict | None, limit: int = 12) -> list[dict]:
    """Declared and observed events on one entity, newest first: label changes, directory changes, alerts, account
    changes. Each item: when (datetime or ISO string), dot (state class), text, optional href."""
    items: list[dict[str, Any]] = []
    for r in requests or []:
        change = ", ".join(f"{_h(k)} → {_h(str(v))}" for k, v in (r.payload or {}).items())
        items.append({"when": r.requested_at, "dot": "warn" if r.status == "pending" else "off",
                      "text": f"{_h(r.action)}: {change} ({r.status}, {r.requested_by})"})
    for c in (posture or {}).get("changes") or []:
        items.append({"when": c.get("detected_at"), "dot": "info" if c.get("expected") else "gap",
                      "text": f"Directory: {c.get('guidance')}" + ("" if c.get("expected") else " · not expected")})
    for a in (observed or {}).get("alerts") or []:
        items.append({"when": a.get("created_at"), "dot": "gap" if a.get("open") else "off",
                      "text": f"Alert {a.get('short_id') or a.get('id')}: {a.get('rule') or a.get('title') or ''}",
                      "alert": a.get("short_id") or a.get("id")})
    for a in (observed or {}).get("account_changes") or []:
        items.append({"when": a.get("last_seen"), "dot": "off",
                      "text": f"Account: {_h(a.get('change'))}" + (f" by {a['by']}" if a.get("by") else "")})

    def key(item):
        w = item["when"]
        return w.isoformat() if hasattr(w, "isoformat") else str(w or "")

    return sorted((i for i in items if i["when"]), key=key, reverse=True)[:limit]


def reach_buckets(hosts: list[dict]) -> list[dict[str, Any]]:
    """Blast radius hosts grouped Tier 0 -> low, noise left out, uncovered ones first in each group."""
    out = []
    counted = [h for h in hosts if not h.get("excluded")]
    if not counted:
        return []
    for level in _CRIT:
        rows = sorted((h for h in counted if (h.get("criticality") or "standard") == level),
                      key=lambda h: (h.get("expected", True), (h.get("host") or "").lower()))
        if rows or level in ("tier0", "critical"):
            uncovered = sum(1 for h in rows if not h.get("expected", True))
            out.append({"level": level, "hosts": rows, "uncovered": uncovered})
    return out


def gaps_first(rows: list[dict]) -> list[dict]:
    """Access rows (accounts on a host, hosts of an account): not covered first, then covered, noise last."""
    return sorted(rows or [], key=lambda r: (bool(r.get("excluded")), bool(r.get("expected", True))))


def _plural(n: int, word: str, many: str | None = None) -> str:
    return f"{n} {word if n == 1 else many or word + 's'}"


def _names(rows: list[dict], key: str, limit: int = 3) -> str:
    names = [r.get(key) or "" for r in rows[:limit]]
    return ", ".join(names) + (f" and {len(rows) - limit} more" if len(rows) > limit else "")


def entity_brief(entity_type: str, *, label: Any, ledger: list[dict], observed: dict | None, posture: dict | None,
                 reach: list[dict], context: list, pending: int, window: int) -> list[dict[str, str]]:
    """What an analyst should know about one host or identity, as a few sentences: what nobody explained first
    (kind "gap"), then what explains activity ("info"), then background ("quiet")."""
    noun = {"host": "host", "identity": "account"}.get(entity_type, entity_type)
    gaps: list[str] = []
    info: list[str] = []
    quiet: list[str] = []
    known = bool(observed and observed.get("known"))

    if label is None:
        gaps.append(f"Nobody has labelled this {noun} yet, so its criticality is the default.")
    rows_key, other = ("accounts", "account") if entity_type == "host" else ("hosts", "host")
    counted = [r for r in (observed or {}).get(rows_key) or [] if not r.get("excluded")] if known else []
    uncovered = [r for r in counted if not r.get("expected")]
    if uncovered:
        what = (f"accounts that logged on in {window} days" if entity_type == "host"
                else f"hosts this account reached in {window} days")
        verb = "is" if len(uncovered) == 1 else "are"
        gaps.append(f"{len(uncovered)} of the {len(counted)} {what} {verb} not covered by a rule: "
                    f"{_names(uncovered, other)}.")
    for x in ledger:
        if x["fit"] == GAP and x["facet"] != "Who logs on where":
            gaps.append(f"{x['facet']}: declared {x['declared'] or 'nothing'}, but observed {x['observed']}"
                        + (f" ({x['note']})." if x.get("note") else "."))
    unexplained = [c for c in (posture or {}).get("changes") or [] if not c.get("expected")]
    if unexplained:
        gaps.append(f"{_plural(len(unexplained), 'directory change')} nobody explained; latest: "
                    f"{(unexplained[0].get('guidance') or '').rstrip('.')}.")
    open_alerts = [a for a in (observed or {}).get("alerts") or [] if a.get("open")]
    if open_alerts:
        gaps.append(f"{_plural(len(open_alerts), 'open alert')} name{'s' if len(open_alerts) == 1 else ''} this "
                    f"{noun}: {open_alerts[0].get('rule') or open_alerts[0].get('title') or open_alerts[0].get('id')}.")

    for item in context:
        until = f" until {item.valid_until:%a %d %b, %H:%M} UTC" if item.valid_until else ""
        info.append(f"{_h(item.kind).capitalize()} “{item.title}” is active{until}: it may explain unusual "
                    "activity.")
    if pending:
        info.append(f"{_plural(pending, 'label change')} {'is' if pending == 1 else 'are'} waiting for SOC approval.")

    reached = sum(len(b["hosts"]) for b in reach)
    if reached:
        t0 = sum(len(b["hosts"]) for b in reach if b["level"] == "tier0")
        who = "the accounts seen here reach" if entity_type == "host" else "it reaches"
        quiet.append(f"If compromised, {who} {_plural(reached, 'host')}"
                     + (f", {t0} of them Tier 0." if t0 else ", none of them Tier 0."))
    if not known and entity_type in ("host", "identity"):
        quiet.append(f"No telemetry about this {noun} yet: what it does appears once collection is on.")
    elif not gaps:
        quiet.insert(0, "Nothing unexplained: what was declared fits what was observed.")
    return ([{"kind": "gap", "text": t} for t in gaps] + [{"kind": "info", "text": t} for t in info]
            + [{"kind": "quiet", "text": t} for t in quiet])


LIST_VIEWS = (("attention", "Needs attention"), ("crown", "Tier 0 and critical"), ("unlabelled", "Unlabelled"),
              ("all", "All"))


def attention(entity_type: str, row: Any, observed: dict | None, unexplained: int = 0) -> list[str]:
    """Why one row of a host / identity list needs an analyst, in a few words each (empty: nothing to do)."""
    label, crit, o = row.label, row.criticality, observed or {}
    why: list[str] = []
    if entity_type == "host":
        if o.get("derived_role") == "domain_controller" and crit != "tier0":
            why.append("Looks like a domain controller, not Tier 0")
        elif o.get("important") and (label is None or crit in LOW):
            why.append("Looks important, not labelled" if label is None else f"Looks important, labelled {crit}")
        if o.get("exposure") == "public" and label is None:
            why.append("Internet-facing, not labelled")
    elif entity_type == "identity" and o.get("privileged"):
        itype = getattr(label, "identity_type", None)
        if not itype:
            why.append("Privileged, no identity type")
        elif itype == "standard_user":
            why.append("Privileged, labelled a standard user")
    if unexplained:
        why.append(f"{unexplained} directory change{'s' if unexplained != 1 else ''} nobody explained")
    return why


def list_views(entity_type: str, rows: list, observed: dict, unexplained: dict) -> dict[str, Any]:
    """Split an entity list into the views of its page: needs attention (most critical first), Tier 0 and critical,
    unlabelled, all. Returns {"why": {id: [reasons]}, "rows": {view: [rows]}, "default": view}."""
    why = {r.entity.id: attention(entity_type, r, observed.get(r.entity.id), unexplained.get(r.entity.id, 0))
           for r in rows} if entity_type in ("host", "identity") else {}
    rank = {c: i for i, c in enumerate(_CRIT)}
    by = {"attention": sorted((r for r in rows if why.get(r.entity.id)),
                              key=lambda r: (rank.get(r.criticality, 9), -len(why[r.entity.id]),
                                             r.entity.display_name.lower())),
          "crown": [r for r in rows if r.criticality in ("tier0", "critical")],
          "unlabelled": [r for r in rows if r.label is None], "all": rows}
    if not why:
        by.pop("attention")
    return {"why": why, "rows": by, "default": "attention" if by.get("attention") else "all"}
