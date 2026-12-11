"""Query catalog parity contract: a connector's native summaries must yield exactly what MasterBlaster builds from the
raw events (docs/TELEMETRY.md, "Query catalog"). Sekoia: SOL vs search jobs, over the same events."""
import itertools
import json
import re
import secrets
import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import delete, select

from masterblaster.connectors import catalog
from masterblaster.connectors.base import CanonicalStream, Customer
from masterblaster.connectors.catalog import LogicalQuery
from masterblaster.connectors.fake.connector import FakeConnector
from masterblaster.connectors.sekoia import summaries
from masterblaster.connectors.sekoia import telemetry as st
from masterblaster.connectors.sekoia.connector import SekoiaConnector
from masterblaster.normalization import schema as idschema

NOW = datetime(2026, 9, 20, 12, 0, tzinfo=UTC)
BS = chr(92)


def iso(t):
    return t.isoformat().replace("+00:00", "Z")


def ts(v):
    return datetime.fromisoformat(str(v).replace("Z", "+00:00"))


# --- the same events, many shapes -----------------------------------------------------------------------------------
def make_events():
    evs, t0 = [], NOW - timedelta(days=2)
    people = [("ann", "Ann Lee"), ("bob", "Bob Ray"), ("cyd", "Cyd Fox")]
    apps = [("app-1", "Teams"), ("app-2", "Outlook")]
    uas = ["Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
           "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 Version/17.1 Safari/605.1.15"]
    for i in range(240):                                   # interactive sign-ins, MFA details flattened like Sekoia
        who, name = people[i % 3]
        app = apps[i % 2]
        evs.append({"timestamp": iso(t0 + timedelta(minutes=7 * i)), "event.category": "authentication",
                    "azuread.category": "SignInLogs", "user.email": f"{who}@corp.example", "user.id": f"x-{i}",
                    "user.full_name": name, "source.ip": f"198.51.100.{i % 5}",
                    "source.geo.country_iso_code": "FR" if i % 7 else "ES", "user_agent.original": uas[i % 2],
                    "azuread.properties.appId": app[0], "azuread.properties.appDisplayName": app[1],
                    "host.name": f"laptop-{who}",
                    "azuread.properties.authenticationRequirement": "multiFactorAuthentication" if i % 4 else
                    "singleFactorAuthentication",
                    "azuread.authenticationDetails.succeeded": "True",
                    "azuread.authenticationDetails.authenticationMethod": "PhoneAppNotification" if i % 3 else
                    "Previously satisfied",
                    "azuread.authenticationDetails.authenticationStepRequirement": "Primary authentication",
                    "azuread.authenticationDetails.authenticationStepResultDetail": "MFA completed in Azure AD"
                    if i % 3 else "First factor requirement satisfied by claim in the token",
                    "azuread.properties.conditionalAccessStatus": "success"})
    for i in range(30):                                    # service principal sign-ins: no email
        evs.append({"timestamp": iso(t0 + timedelta(minutes=31 * i)), "event.category": "authentication",
                    "azuread.category": "ServicePrincipalSignInLogs", "user.id": "sp-backup",
                    "azuread.properties.appId": "app-9", "azuread.properties.appDisplayName": "Backup"})
    for i, (who, kind, level, state) in enumerate([       # Entra ID Protection risk detections (UserRiskEvents)
            ("ann", "impossibleTravel", "low", "atRisk"), ("ann", "impossibleTravel", "high", "atRisk"),
            ("ann", "unfamiliarFeatures", "medium", "atRisk"), ("bob", "anonymizedIPAddress", "medium", "dismissed"),
            ("ann", "impossibleTravel", "low", "atRisk")]):       # older than the high one: must not win
        at = t0 + timedelta(hours=(3, 9, 5, 4, 1)[i])
        evs.append({"timestamp": iso(at), "event.category": "authentication", "azuread.category": "UserRiskEvents",
                    "user.email": f"{who}@corp.example", "user.id": f"r-{i}", "event.reason": kind,
                    "azuread.properties.riskEventType": kind, "azuread.properties.riskLevel": level,
                    "azuread.properties.riskState": state, "azuread.properties.riskDetail": "none",
                    "azuread.properties.detectionTimingType": "offline", "source.ip": f"203.0.113.{i}",
                    "source.geo.country_iso_code": "BR"})
    for i in range(60):                                    # Office 365 log-ins
        who = people[i % 3][0]
        evs.append({"timestamp": iso(t0 + timedelta(minutes=13 * i)), "event.category": "authentication",
                    "office365.record_type": 15, "service.name": "AzureActiveDirectory",
                    "user.email": f"{who}@corp.example", "user.id": f"{who}@corp.example",
                    "user.name": f"{who}@corp.example", "source.geo.country_iso_code": "FR",
                    "user_agent.original": uas[0], "office365.context.client.id": "c-1",
                    "office365.context.client.name": "Browser",
                    "event.action": "UserLoggedIn" if i % 10 else "UserLoginFailed"})
    for i in range(10):                                    # Office 365 directory audit (record type 8)
        who = people[i % 3][0]
        base = {"timestamp": iso(t0 + timedelta(minutes=29 * i)), "event.category": ["iam"],
                "office365.record_type": 8, "service.name": "AzureActiveDirectory",
                "user.email": "admin@corp.example", "user.id": "admin@corp.example", "user.name": "admin@corp.example"}
        if i < 7:                                          # membership: added, and one removal
            grp = ("Finance-Users", "g-fin") if i % 2 else ("Domain-Admins-Cloud", "g-adm")
            act = "Remove member from group." if i == 6 else "Add member to group."
            evs.append({**base, "event.action": act, "office365.audit.object_id": f"{who}@corp.example",
                        "office365.context.modified_properties": [
                            {"Name": "Group.DisplayName", "NewValue": grp[0], "OldValue": ""},
                            {"Name": "Group.ObjectID", "NewValue": grp[1], "OldValue": ""}]})
        else:                                              # consents (a user's and an admin's)
            evs.append({**base, "event.action": "Consent to application", "user.email": f"{who}@corp.example",
                        "office365.audit.object_id": f"sp-{i}", "office365.context.modified_properties": [
                            {"Name": "ConsentContext.IsAdminConsent", "NewValue": "True" if i == 9 else "False"},
                            {"Name": "ConsentContext.IsAppOnly", "NewValue": "False"},
                            {"Name": "ConsentAction.Permissions", "NewValue": "Mail.Read offline_access"},
                            {"Name": "TargetId.ServicePrincipalNames", "NewValue": f"app-{i}"}]})
        upd = {**base, "event.action": "Update user", "office365.audit.object_id": f"{who}@corp.example"}
        if i % 3 == 0:                 # one property: Sekoia flattens a one-item list into scalar fields
            upd.update({"office365.context.modified_properties.Name": "PhoneNumber",
                        "office365.context.modified_properties.NewValue": "+1-555-0100"})
        elif i == 4:                   # several properties, the account disabled
            upd["office365.context.modified_properties"] = [
                {"Name": "AccountEnabled", "NewValue": "False", "OldValue": "True"},
                {"Name": "Department", "NewValue": "Sales", "OldValue": "IT"}]
        evs.append(upd)
    for i in range(8):                                     # Entra audit log (AuditLogs)
        who = people[i % 3][0]
        base = {"timestamp": iso(t0 + timedelta(minutes=37 * i + 3)), "event.category": ["iam"],
                "azuread.category": "AuditLogs", "azuread.identity": "Helpdesk Admin",
                "user.target.name": f"{who}@corp.example", "user.name": f"{who}@corp.example"}
        if i < 4:                      # membership: Sekoia puts the group on changes (add) / target (remove)
            add = i != 3
            g = "user.changes.group" if add else "user.target.group"
            evs.append({**base, "event.action": "Add member to group" if add else "Remove member from group",
                        f"{g}.id": "g-ops", f"{g}.name": "Ops",
                        ("user.target.group" if add else "user.changes.group") + ".id": "null"})
        elif i < 6:                    # account created (list, with the targeted-user entry)
            evs.append({**base, "event.action": "Add user", "action.properties": [
                {"name": "AccountEnabled", "newValue": "[true]", "oldValue": "[]"},
                {"name": "UserType", "newValue": '["Member"]', "oldValue": "[]"},
                {"id": "x", "name": f"{who}@corp.example", "type": "targetedUser"}]})
        else:                          # password change: only the targeted-user entry, flattened
            evs.append({**base, "event.action": "Change user password", "action.properties.id": "x",
                        "action.properties.name": f"{who}@corp.example", "action.properties.type": "targetedUser"})
    for i in range(12):                                    # Windows logons
        evs.append({"timestamp": iso(t0 + timedelta(hours=i)), "event.category": "authentication",
                    "event.dataset": "device_logon_events", "user.target.name": "ann", "user.target.domain": "CORP",
                    "host.id": "agent-1", "host.name": "laptop-ann",
                    "action.properties.LogonType": "Interactive" if i % 2 else "RemoteInteractive",
                    "action.properties.WorkstationName": "laptop-bob" if i % 3 == 0 else "-",
                    "event.outcome": "success"})
    for i in range(40):                                    # Defender processes, long command lines included
        evs.append({"timestamp": iso(t0 + timedelta(minutes=50 * i)), "event.category": "process",
                    "host.id": f"agent-{i % 2}", "host.name": f"laptop-{'ann' if i % 2 else 'bob'}",
                    "process.executable": f"C:{BS}Windows{BS}{'notepad' if i % 3 else 'powershell'}.exe",
                    "process.parent.executable": f"C:{BS}Windows{BS}explorer.exe", "user.name": "ann",
                    "user.domain": "CORP", "process.command_line": "x" * (300 + i), "host.os.type": "windows"})
    for i in range(10):                                    # CrowdStrike: process + network accesses
        evs.append({"timestamp": iso(t0 + timedelta(minutes=90 * i)), "sekoiaio.intake.dialect": "crowdstrike falcon",
                    "host.id": "cs-1", "host.name": "srv-1", "process.name": "nginx.exe",
                    "crowdstrike.network_accesses.LocalAddress": "10.0.0.5",
                    "crowdstrike.network_accesses.LocalPort": 443,
                    "crowdstrike.network_accesses.RemoteAddress": f"203.0.113.{i}",
                    "crowdstrike.network_accesses.RemotePort": 50000 + i,
                    "crowdstrike.network_accesses.ConnectionDirection": 0})
    evs.append({"timestamp": iso(t0 + timedelta(hours=30)), "sekoiaio.intake.dialect": "crowdstrike falcon",
                "host.id": "cs-1", "host.name": "srv-1", "process.name": "sshd.exe",     # two accesses in one event
                "crowdstrike.network_accesses.LocalAddress": ["10.0.0.5", "10.0.0.5"],
                "crowdstrike.network_accesses.LocalPort": [22, 3389],
                "crowdstrike.network_accesses.RemoteAddress": ["198.51.100.1", "10.0.0.8"],
                "crowdstrike.network_accesses.RemotePort": [50001, 50002],
                "crowdstrike.network_accesses.ConnectionDirection": [0, "1"]})
    for i in range(50):                                    # network: with ports, and without (no record either way)
        with_ports = i % 2 == 0
        ev = {"timestamp": iso(t0 + timedelta(minutes=17 * i)), "event.category": "network", "source.ip": "10.0.0.9"}
        if with_ports:
            ev.update({"host.id": "agent-9", "host.name": "srv-9", "source.port": 22 if i % 4 else 3389,
                       "destination.ip": "192.0.2.7" if i % 3 else "10.0.0.1", "destination.port": 40000 + i,
                       "network.direction": "inbound", "process.name": "sshd"})
        evs.append(ev)
    return evs


# --- a fake Sekoia: search jobs (dork, 1,000-result paging limit) and SOL runs (our SOL, row cap) ------------------
class FakeSekoia:
    def __init__(self, events, row_cap=10_000, event_cap=None):
        self.events, self.row_cap, self.jobs, self.runs, self.calls = events, row_cap, {}, {}, []
        self._ids = itertools.count()      # atomic: concurrent pipes must never share a run id
        self.event_cap = event_cap      # grouped queries silently see only the first N events (a real SOL shape)

    @staticmethod
    def dork(ev, term):
        for part in term.split(" AND "):
            neg = part.startswith("NOT ")
            field, value = part.removeprefix("NOT ").split(":", 1)
            hit = str(ev.get(field)) == value.strip('"')
            if hit == neg:
                return False
        return True

    def sol_filter(self, ev, cond):
        """Our SOL ``where``: and / or (``and`` binds tighter), parentheses, and the predicates below."""
        s = cond.strip()
        for sep, combine in ((" or ", any), (" and ", all)):
            parts = self.split_top(s, sep)
            if len(parts) > 1:
                return combine(self.sol_filter(ev, p) for p in parts)
        if s.startswith("(") and s.endswith(")") and self.split_top(s, "\0", closes_at_end=True):
            return self.sol_filter(ev, s[1:-1])
        return self.pred(ev, s)

    @staticmethod
    def split_top(s, sep, closes_at_end=False):
        """``s`` split on ``sep`` outside parentheses, brackets and quotes (``closes_at_end``: instead, whether the
        opening parenthesis closes at the very end)."""
        parts, depth, quoted, cur, i = [], 0, False, "", 0
        while i < len(s):
            ch = s[i]
            if ch == '"' and (i == 0 or s[i - 1] != "\\"):
                quoted = not quoted
            elif not quoted and ch in "([":
                depth += 1
            elif not quoted and ch in ")]":
                depth -= 1
                if closes_at_end and depth == 0:
                    return i == len(s) - 1
            if not quoted and depth == 0 and s.startswith(sep, i):
                parts.append(cur)
                cur, i = "", i + len(sep)
                continue
            cur += ch
            i += 1
        return [p.strip() for p in parts + [cur]]

    @staticmethod
    def pred(ev, p):
        m = re.fullmatch(r'timestamp (>=|<) "(.+)"', p)
        if m:
            t, ref = ts(ev["timestamp"]), ts(m.group(2))
            return t >= ref if m.group(1) == ">=" else t < ref

        def values(field):                          # a list field matches when any of its values does, as in SOL
            v = ev.get(field)
            return [str(x) for x in v] if isinstance(v, list) else [str(v)]
        m = re.fullmatch(r"(\S+) in \[(.+)\]", p)
        if m:
            return bool(set(values(m.group(1))) & {x.strip().strip('"') for x in m.group(2).split(",")})
        m = re.fullmatch(r'(\S+) (==|!=) (null|"(.*)")', p)
        assert m, f"unexpected SOL predicate {p!r}"
        field, op, val = m.group(1), m.group(2), m.group(4)
        hit = ev.get(field) is None if val is None else val in values(field)
        return hit if op == "==" else not hit

    def run_sol(self, q, communities=None):
        """``communities``: the run's community_uuids; an event tagged with another customer is not seen."""
        m = re.fullmatch(r"events \| where (.+?) \| (.+)", q)
        assert m, q
        evs = [dict(e) for e in self.events if self.sol_filter(e, m.group(1)) and (
            not communities or e.get(summaries.CUSTOMER_FIELD) in (None, *communities))]
        tail = m.group(2)
        while tail.startswith("extend "):                     # extend x = coalesce(a, b, ...)
            ext, _, tail = tail.partition(" | ")
            mm = re.fullmatch(r"extend (\w+) = coalesce\((.+)\)", ext)
            assert mm, ext
            fields = [f.strip() for f in mm.group(2).split(",")]
            for e in evs:
                e[mm.group(1)] = next((e[f] for f in fields if e.get(f) is not None), None)
        assert re.fullmatch(r"aggregate .+|order by timestamp desc \| limit \d+ \| select .+", tail), tail
        if tail.startswith("aggregate"):
            if " by " not in tail:                             # plain count
                return [{"n": len(evs)}]
            keys = [k.strip() for k in tail.split(" by ", 1)[1].split(",")]
            groups = {}
            # the cap hits the wide data query; the one-field completeness count is not cut
            for e in (evs[:self.event_cap] if len(keys) > 1 else evs):
                frozen = tuple(tuple(v) if isinstance(v, list) else v for v in (e.get(k) for k in keys))
                g = groups.setdefault(frozen, {"n": 0, "first": e["timestamp"], "last": e["timestamp"]})
                g["n"] += 1
                g["first"], g["last"] = min(g["first"], e["timestamp"]), max(g["last"], e["timestamp"])
            rows = [{**{kk: list(v) if isinstance(v, tuple) else v for kk, v in zip(keys, k, strict=True)}, **g}
                    for k, g in groups.items()]                  # multi-valued fields come back as lists, as in SOL
        else:
            fields = [f.strip() for f in tail.split(" select ", 1)[1].split(",")]
            rows = []
            for e in sorted(evs, key=lambda e: e["timestamp"], reverse=True):
                row = {f: e.get(f) for f in fields}
                for f in fields:          # selecting a parent returns its flattened children too, as in SOL
                    row.update({k: v for k, v in e.items() if k.startswith(f + ".")})
                rows.append(row)
        return rows[:self.row_cap]                       # silently truncated, like the platform

    def handler(self, req):
        self.calls.append((req.method, req.url.path))
        p = req.url.path
        if req.method == "POST" and p.endswith("/v1/notebooks/queries/runs"):
            uid = f"run-{next(self._ids)}"
            qd = json.loads(req.content)["query_definition"]
            self.runs[uid] = self.run_sol(qd["ql_query"], qd.get("community_uuids"))
            return httpx.Response(201, json={"uuid": uid, "task_id": "t"})
        if req.method == "GET" and "/v1/notebooks/queries/runs/" in p:
            rows = self.runs[p.rsplit("/", 1)[-1]]
            off, lim = int(req.url.params.get("offset", 0)), int(req.url.params.get("limit", 100))
            return httpx.Response(200, json={"status": "finished", "total": len(rows), "results": rows[off:off + lim]})
        if req.method == "POST" and p.endswith("/search/jobs"):
            body = json.loads(req.content)
            lo, hi = ts(body["earliest_time"]), ts(body["latest_time"])
            hits = [e for e in self.events if lo <= ts(e["timestamp"]) <= hi and self.dork(e, body["term"])]
            uid = f"job-{next(self._ids)}"
            self.jobs[uid] = hits
            return httpx.Response(200, json={"uuid": uid})
        if req.method == "GET" and p.endswith("/events"):
            hits = self.jobs[p.split("/")[-2]][:1000]
            off, lim = int(req.url.params.get("offset", 0)), int(req.url.params.get("limit", 1000))
            return httpx.Response(200, json={"items": [json.dumps(e) for e in hits[off:off + lim]]})
        if req.method == "GET" and "/search/jobs/" in p:
            return httpx.Response(200, json={"status": 2, "total": len(self.jobs[p.rsplit("/", 1)[-1]])})
        if req.method == "GET" and p.endswith("/v1/sic/alerts"):          # alerts updated in the window, paged
            lo, hi = (ts(x) for x in req.url.params["date[updated_at]"].split(","))
            hits = [a for a in getattr(self, "alerts", []) if lo <= datetime.fromtimestamp(a["updated_at"], UTC) <= hi]
            off, lim = int(req.url.params.get("offset", 0)), int(req.url.params.get("limit", 100))
            return httpx.Response(200, json={"items": hits[off:off + lim], "total": len(hits)})
        if req.method == "GET" and "/v2/asset-management/assets/" in p:
            found = getattr(self, "assets", {}).get(p.rsplit("/", 1)[-1])
            return httpx.Response(200, json=found) if found else httpx.Response(404, json={})
        return httpx.Response(404, json={})


def sekoia(fake, **settings):
    c = SekoiaConnector({"api_url": "https://app.usa1.sekoia.io/api", "api_key": secrets.token_hex(8), **settings},
                        transport=httpx.MockTransport(fake.handler), poll_seconds=0)
    c.backfill_days = 7
    return c


CUSTOMER = Customer("community-1", "Customer")
# snapshot fields (the identity schema's sign-in "state" fields) are not part of counted facts; ASN is added later
LATEST_ONLY = {idschema.internal_key("sign_in", n) for n in idschema.fields("sign_in")
               if idschema.role("sign_in", n) == "state"} | {"asn", "asn_type"}
NOT_STORED = {"command_line", "hash"}    # MasterBlaster stores neither; summaries do not group by them


def fold(records, weighted):
    out = defaultdict(lambda: [0, None, None])
    for r in records:
        key = tuple(sorted((k, str(v)) for k, v in r.items()
                           if k not in {"timestamp", "count", "first_seen", "summary"} | LATEST_ONLY | NOT_STORED))
        n = int(r.get("count", 1)) if weighted else 1
        first, last = ts(r.get("first_seen") or r["timestamp"]), ts(r["timestamp"])
        row = out[key]
        row[0] += n
        row[1] = first if row[1] is None else min(row[1], first)
        row[2] = last if row[2] is None else max(row[2], last)
    return dict(out)


def raw_records(c, stream):
    cursor, out = None, []
    for _ in range(500):
        page = c.fetch(CUSTOMER, stream, cursor, NOW)
        out += page.items
        cursor = page.next_cursor
        if page.exhausted:
            return out
    raise AssertionError("raw fetch did not finish")


@pytest.mark.parametrize("stream", [CanonicalStream.SIGN_IN, CanonicalStream.AUTHENTICATION,
                                    CanonicalStream.PROCESS_START, CanonicalStream.NETWORK_CONNECTION])
@pytest.mark.parametrize("row_cap", [10_000, 7])      # 7: forces the cap-splitting path on every query
def test_native_summaries_equal_raw_events(stream, row_cap, monkeypatch):
    fake = FakeSekoia(make_events(), row_cap=row_cap)
    monkeypatch.setattr(summaries, "ROW_CAP", row_cap)
    c = sekoia(fake)
    raw = fold(raw_records(c, stream), weighted=False)
    native = []
    for q in catalog.STREAM_QUERIES[stream]:
        s = c.summarize(CUSTOMER, q, NOW - timedelta(days=7), NOW + timedelta(seconds=1))
        assert s.complete, s.note
        native += s.records
    assert raw and fold(native, weighted=True) == raw
    runs = [p for m, p in fake.calls if p.endswith("/queries/runs")]
    assert runs and {m for m, _ in fake.calls} <= {"GET", "POST"}


def test_short_grouped_results_are_split_until_they_add_up(monkeypatch):
    """SOL can aggregate only part of the events without saying so (seen with ``extend``, which no query uses now);
    with MB_SOL_VERIFY=always every result is checked against a count and a short one is split."""
    monkeypatch.setattr(summaries, "VERIFY", "always")
    fake = FakeSekoia(make_events(), event_cap=25)
    c = sekoia(fake)
    for stream in (CanonicalStream.SIGN_IN, CanonicalStream.AUTHENTICATION):
        raw = fold([r for r in raw_records(c, stream) if r["type"] != "risk"], weighted=False)   # own query
        q = catalog.STREAM_QUERIES[stream][0]
        s = c.summarize(CUSTOMER, q, NOW - timedelta(days=7), NOW + timedelta(seconds=1))
        assert s.complete and fold(s.records, weighted=True) == raw
    dense = [{**e, "timestamp": iso(NOW - timedelta(days=1))} for e in make_events()[:60]]   # 60 in one instant
    s = sekoia(FakeSekoia(dense, event_cap=25)).summarize(CUSTOMER, LogicalQuery.SIGNIN_SUMMARY,
                                                          NOW - timedelta(days=2), NOW)
    assert not s.complete and "incomplete" in s.note                                       # reported, not hidden


def test_crowdstrike_accesses_lists_and_string_directions():
    base = {"timestamp": iso(NOW), "sekoiaio.intake.dialect": "crowdstrike falcon", "host.name": "srv-1",
            "crowdstrike.network_accesses.LocalAddress": ["10.0.0.5", "10.0.0.5"],
            "crowdstrike.network_accesses.LocalPort": [22, "443"],
            "crowdstrike.network_accesses.RemoteAddress": ["198.51.100.1", "10.0.0.8"],
            "crowdstrike.network_accesses.RemotePort": [50001, "50002"],
            "crowdstrike.network_accesses.ConnectionDirection": [0, "1"]}
    def netconns(ev):
        return [r for r in st.to_records(CanonicalStream.PROCESS_START, "", ev) if r["type"] == "netconn"]
    recs = netconns(base)
    assert [(r["local_port"], r["direction"]) for r in recs] == [(22, "inbound"), (443, "outbound")]
    single = {**base, **{f"crowdstrike.network_accesses.{k}": v[1] for k, v in (
        ("LocalAddress", base["crowdstrike.network_accesses.LocalAddress"]),
        ("LocalPort", base["crowdstrike.network_accesses.LocalPort"]),
        ("RemoteAddress", base["crowdstrike.network_accesses.RemoteAddress"]),
        ("RemotePort", base["crowdstrike.network_accesses.RemotePort"]),
        ("ConnectionDirection", base["crowdstrike.network_accesses.ConnectionDirection"]))}}
    assert [r["direction"] for r in netconns(single)] == ["outbound"]      # raw "1" was "inbound" before


def test_decision_tree():
    c = sekoia(FakeSekoia([]))
    assert {s: catalog.plan(c, s) for s in CanonicalStream} == {
        CanonicalStream.SIGN_IN: "native", CanonicalStream.AUTHENTICATION: "native",
        CanonicalStream.PROCESS_START: "native", CanonicalStream.NETWORK_CONNECTION: "native",
        CanonicalStream.DIRECTORY_CHANGE: "native"}
    assert all(catalog.plan(FakeConnector({"customers": "a"}), s) == "raw" for s in CanonicalStream)


class RawOnlySekoia(SekoiaConnector):
    def summary_queries(self):
        return set()


async def test_collector_native_and_raw_give_identical_facts(engines, box):
    """End to end: two customers, same events, one collected natively (SOL), one from raw events."""
    from masterblaster.core import tenancy
    from masterblaster.core.audit import Actor
    from masterblaster.core.db import scoped_session
    from masterblaster.core.models import Customer as CustomerRow
    from masterblaster.core.models import Host, Identity
    from masterblaster.machine import collect
    from masterblaster.machine.models import (
        HostListener,
        HostProcessSeen,
        HostUserSeen,
        IdentityAccountChange,
        IdentityAppSeen,
        IdentityAsnSeen,
        IdentityGroupChange,
        IdentityPlatformSeen,
        IdentityRisk,
        IdentityUaSeen,
        OAuthGrant,
        TelemetryWatermark,
    )
    system = Actor.system("test")
    fake = FakeSekoia(make_events())
    customers = {}
    async with scoped_session(engines["app"], all_customers=True) as s:
        for label in ("native", "raw"):
            tenant = await tenancy.create_tenant(s, box, system, name=f"T-{uuid.uuid4().hex[:6]}", siem_type="fake",
                                                 settings={"customers": label})
            await tenancy.sync_customers(s, box, system, tenant)
            customers[label] = await s.scalar(select(CustomerRow).where(CustomerRow.tenant_id == tenant.id))
    native_c = sekoia(fake)
    raw_c = RawOnlySekoia({"api_url": "https://app.usa1.sekoia.io/api", "api_key": "k"},
                          transport=httpx.MockTransport(fake.handler), poll_seconds=0)
    raw_c.backfill_days = 7
    res = await collect.collect_customer(engines["app"], native_c, customers["native"],
                                         until=NOW + timedelta(minutes=5))
    assert res.modes["sign_in"] == "native" and res.modes["directory_change"] == "native" and not res.errors
    for _ in range(25):        # the raw path pauses a stream at an empty window until the next round: run rounds
        res = await collect.collect_customer(engines["app"], raw_c, customers["raw"], until=NOW + timedelta(minutes=5))
        assert res.modes["sign_in"] == "raw" and not res.errors

    async def facts(customer):
        async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
            hosts = {h.id: h.display_name.lower() for h in (await s.scalars(select(Host))).all()}
            idents = {i.id: i.display_name.lower() for i in (await s.scalars(select(Identity))).all()}
            out = {}
            for model, keys in ((IdentityPlatformSeen, ("identity_id", "platform")),
                                (IdentityAsnSeen, ("identity_id", "asn", "country")),
                                (IdentityUaSeen, ("identity_id", "ua_family", "ua_major")),
                                (IdentityAppSeen, ("identity_id", "app_id", "app_name")),
                                (HostUserSeen, ("host_id", "identity_id", "logon_types")),
                                (HostProcessSeen, ("host_id", "normalized_path", "parent_path", "fidelity")),
                                (HostListener, ("host_id", "bind_addr", "port", "process", "external_peer_seen")),
                                (IdentityRisk, ("identity_id", "risk_type", "level", "state", "detail", "timing",
                                                "last_ip", "last_country")),
                                (IdentityGroupChange, ("identity_id", "group_key", "group_name", "last_change",
                                                       "last_actor", "added", "removed")),
                                (OAuthGrant, ("app_id", "sp_id", "consent_type", "granted_by")),
                                (IdentityAccountChange, ("identity_id", "change", "account_enabled", "last_actor"))):
                rows = set()
                for r in (await s.scalars(select(model))).all():
                    name = tuple(hosts.get(getattr(r, k), idents.get(getattr(r, k), getattr(r, k))) for k in keys)
                    cnt = next((getattr(r, c) for c in ("count", "exec_count", "event_count") if hasattr(r, c)), None)
                    rows.add((name, cnt, r.first_seen, r.last_seen))
                out[model.__tablename__] = rows
            wms = {w.stream: json.loads(w.cursor or "{}").get("mode") for w in
                   (await s.scalars(select(TelemetryWatermark))).all()}
            return out, wms
    (n, n_wm), (r, r_wm) = await facts(customers["native"]), await facts(customers["raw"])
    for table in r:
        assert n[table] == r[table], table
    assert sum(len(v) for v in n.values()) > 20
    risk = {row[0][:4]: row[1] for row in n["identity_risk"]}     # newest detection sets level and state
    assert risk == {("ann lee", "impossibleTravel", "high", "atRisk"): 3,
                    ("ann lee", "unfamiliarFeatures", "medium", "atRisk"): 1,
                    ("bob ray", "anonymizedIPAddress", "medium", "dismissed"): 1}
    groups = {row[0][:2]: row[0][3:] for row in n["identity_group_change"]}   # last change, actor, added, removed
    assert len(groups) == 9 and groups[("ann lee", "g-adm")] == ("removed", "admin@corp.example", 1, 1)
    assert groups[("bob ray", "g-fin")] == ("added", "admin@corp.example", 1, 0)
    assert groups[("ann lee", "g-ops")] == ("removed", "Helpdesk Admin", 1, 1)          # Entra audit log
    accounts = {row[0][:2]: (row[0][2], row[1]) for row in n["identity_account_change"]}  # (enabled, count)
    assert accounts[("ann lee", "updated")] == (None, 4) and accounts[("bob ray", "updated")] == (False, 3)
    assert accounts[("cyd fox", "created")] == (True, 1) and accounts[("ann lee", "password_changed")] == (None, 1)
    assert {row[0] for row in n["oauth_grant"]} == {("app-7", "sp-7", "Principal", "bob@corp.example"),
                                                    ("app-8", "sp-8", "Principal", "cyd@corp.example"),
                                                    ("app-9", "sp-9", "AllPrincipals", "ann@corp.example")}
    assert n_wm["sign_in"] == "native" and r_wm["sign_in"] != "native"


class SlowSekoia(SekoiaConnector):
    """Records how many summary calls are in flight at once."""
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        import threading
        self.lock, self.live, self.peak = threading.Lock(), 0, 0

    def summarize(self, customer, query, start, end):
        import time
        with self.lock:
            self.live += 1
            self.peak = max(self.peak, self.live)
        try:
            time.sleep(0.05)
            return super().summarize(customer, query, start, end)
        finally:
            with self.lock:
                self.live -= 1


async def test_streams_collect_concurrently(engines, box):
    """One pipe per stream: the streams' SIEM queries overlap, and every stream still lands without error."""
    from masterblaster.core import tenancy
    from masterblaster.core.audit import Actor
    from masterblaster.core.db import scoped_session
    from masterblaster.core.models import Customer as CustomerRow
    from masterblaster.machine import collect
    from masterblaster.machine.models import TelemetryWatermark
    fake = FakeSekoia(make_events())
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, Actor.system("test"), name=f"T-{uuid.uuid4().hex[:6]}",
                                             siem_type="fake", settings={"customers": "pipes"})
        await tenancy.sync_customers(s, box, Actor.system("test"), tenant)
        customer = await s.scalar(select(CustomerRow).where(CustomerRow.tenant_id == tenant.id))
    c = SlowSekoia({"api_url": "https://app.usa1.sekoia.io/api", "api_key": "k"},
                   transport=httpx.MockTransport(fake.handler), poll_seconds=0)
    res = await collect.collect_customer(engines["app"], c, customer, until=NOW + timedelta(minutes=5))
    assert not res.errors and c.peak >= 2
    assert list(res.records) == [str(s) for s in collect.STREAMS if str(s) in res.records]     # stable order
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        wms = {w.stream: w.cursor for w in (await s.scalars(select(TelemetryWatermark))).all()}
    assert all('"mode": "native"' in (wms.get(str(st_)) or "") for st_ in (
        CanonicalStream.SIGN_IN, CanonicalStream.AUTHENTICATION, CanonicalStream.PROCESS_START,
        CanonicalStream.NETWORK_CONNECTION))


async def test_context_loop_collects_every_interval(engines, box, monkeypatch):
    """Context loop: a stream collected less than context_interval ago (default 6 h) waits; a backlog or a due
    interval collects. Adaptive: a stream that keeps finding nothing waits 2x, then 4x (at most 24 h)."""
    from masterblaster.core import tenancy
    from masterblaster.core.audit import Actor
    from masterblaster.core.db import scoped_session
    from masterblaster.core.models import Customer as CustomerRow
    from masterblaster.machine import collect
    from masterblaster.machine.models import TelemetryWatermark
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, Actor.system("test"), name=f"T-{uuid.uuid4().hex[:6]}",
                                             siem_type="fake", settings={"customers": "loop"})
        await tenancy.sync_customers(s, box, Actor.system("test"), tenant)
        customer = await s.scalar(select(CustomerRow).where(CustomerRow.tenant_id == tenant.id))
    c = sekoia(FakeSekoia(make_events()))
    assert c.context_interval == timedelta(hours=6)
    monkeypatch.setattr(collect, "ADAPTIVE_INTERVAL", False)               # the plain interval first
    # real time: caught up
    first = await collect.collect_customer(engines["app"], c, customer, until=datetime.now(UTC))
    assert not first.waiting and not first.errors
    soon = await collect.collect_customer(engines["app"], c, customer, until=datetime.now(UTC) + timedelta(hours=1))
    assert set(soon.waiting) == {"sign_in", "authentication", "process_start", "network_connection",
                                 "directory_change", "alert"} and not soon.records
    later = await collect.collect_customer(engines["app"], c, customer, until=datetime.now(UTC) + timedelta(hours=7))
    assert not later.waiting
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:      # a backlog is always due
        wm = await s.get(TelemetryWatermark, (customer.id, "sign_in"))
        wm.cursor = json.dumps({"mode": "native", "since": wm.cursor and json.loads(wm.cursor)["since"],
                                "caught_up": False})
    again = await collect.collect_customer(engines["app"], c, customer, until=datetime.now(UTC) + timedelta(hours=8),
                                        streams=(CanonicalStream.SIGN_IN,))
    assert "sign_in" not in again.waiting
    assert sekoia(FakeSekoia([]), context_interval_hours="1").context_interval == timedelta(hours=1)
    monkeypatch.setattr(collect, "ADAPTIVE_INTERVAL", True)                # these streams found nothing (old data)
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        wm = await s.get(TelemetryWatermark, (customer.id, "process_start"))
        quiet = json.loads(wm.cursor)["quiet"]
    assert quiet >= 1 and collect.stream_interval(c, wm.cursor) == timedelta(hours=6 * 2 ** min(quiet, 2))
    assert collect.stream_interval(c, json.dumps({"quiet": 9})) == timedelta(hours=24)       # never more than a day
    assert collect.stream_interval(c, json.dumps({"quiet": 0})) == timedelta(hours=6)


async def test_alerts_collected_linked_and_in_blast_radius(engines, box, monkeypatch):
    """Alerts on the context loop: read by update time, their assets resolved once to hosts / identities, open ones
    in blast radius (profile impact), closed ones history; the alert view reads the stored links."""
    from masterblaster.core import tenancy
    from masterblaster.core.audit import Actor
    from masterblaster.core.db import scoped_session
    from masterblaster.core.models import Customer as CustomerRow
    from masterblaster.core.models import Host, Identity
    from masterblaster.machine import alert_links, collect
    from masterblaster.machine.models import SiemAlert, SiemAlertAsset
    from masterblaster.publish import records
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, Actor.system("test"), name=f"T-{uuid.uuid4().hex[:6]}",
                                             siem_type="fake", settings={"customers": "al"})
        await tenancy.sync_customers(s, box, Actor.system("test"), tenant)
        customer = await s.scalar(select(CustomerRow).where(CustomerRow.tenant_id == tenant.id))
    fake = FakeSekoia(make_events())
    day = int((NOW - timedelta(days=1)).timestamp())

    def alert(uid, status, urgency, assets):
        return {"uuid": uid, "short_id": f"AL-{uid}", "title": f"Alert {uid}", "rule": {"name": f"Rule {uid}"},
                "urgency": {"value": urgency}, "status": {"name": status}, "created_at": day, "updated_at": day,
                "first_seen_at": day, "last_seen_at": day, "assets": assets}
    fake.alerts = [alert("a1", "Pending", 80, ["as-ann", "as-host"]), alert("a2", "Closed", 40, ["as-bob"]),
                   alert("a3", "Ongoing", 30, ["as-ghost"])]
    fake.assets = {"as-ann": {"name": "ann", "type": "account"},               # a user name: matches ann@corp.example
                   "as-host": {"name": "laptop-ann", "type": "host"},
                   "as-bob": {"name": "Bob Ray", "type": "account"},           # a display name
                   "as-ghost": {"name": "nobody-known", "type": "account"}}
    monkeypatch.setattr(alert_links, "LOOKUPS_PER_RUN", 3)
    res = await collect.collect_customer(engines["app"], sekoia(fake), customer, until=NOW + timedelta(minutes=5))
    assert not res.errors and res.records["alert"] == 3
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:      # 3 lookups per run: one left
        assert len((await s.scalars(select(SiemAlertAsset))).all()) == 3
    later = await collect.collect_customer(engines["app"], sekoia(fake), customer, until=NOW + timedelta(minutes=6))
    assert not later.errors and "alert" not in later.waiting                   # a backlog stays due
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        assert len((await s.scalars(select(SiemAlert))).all()) == 3
        assets = {a.asset_id: a for a in (await s.scalars(select(SiemAlertAsset))).all()}
        ann = await s.scalar(select(Identity).where(Identity.display_name == "Ann Lee"))
        bob = await s.scalar(select(Identity).where(Identity.display_name == "Bob Ray"))
        laptop = await s.scalar(select(Host).where(Host.display_name.ilike("laptop-ann")))
        assert (assets["as-ann"].entity_id, assets["as-bob"].entity_id, assets["as-host"].entity_id) == (
            ann.id, bob.id, laptop.id)
        assert assets["as-ghost"].entity_id is None                            # unknown: stored, not invented
        open_ = await alert_links.entity_alerts(s, customer.id, open_only=True)
        assert [a["id"] for a in open_[ann.id]] == ["a1"] and bob.id not in open_   # a2 is closed: history only
        subjects = await alert_links.stored_subjects(s, customer.id, "AL-a1")
        assert (subjects["hosts"], subjects["accounts"]) == (["laptop-ann"], ["ann"])
        profiles = {r.record_id: r for r in await records.collect(s, customer.id, NOW)}
    ann_impact = profiles[f"identity_profile:{ann.id}"].fields["impact"]
    assert "alerts:open" in ann_impact and "alerts:open_high" in ann_impact
    assert "alerts:open" in profiles[f"asset_profile:{laptop.id}"].fields["impact"]
    assert "open SIEM alert" in profiles[f"identity_profile:{ann.id}"].fields["guidance"]
    assert not any(i.startswith("alerts:open") and i != "alerts:open_in_reach"
                   for i in profiles[f"identity_profile:{bob.id}"].fields["impact"])
    again = await collect.collect_customer(engines["app"], sekoia(fake), customer, until=NOW + timedelta(minutes=6))
    assert again.records.get("alert", 0) == 0                                  # nothing new since: no re-read


def _fresh_directory_events(now):
    """Office 365 audit events an hour old: a group join, a disabled account, an admin consent."""
    at = iso(now - timedelta(hours=1))
    base = {"timestamp": at, "event.category": ["iam"], "office365.record_type": 8,
            "service.name": "AzureActiveDirectory", "user.email": "admin@corp.example"}
    return [{**base, "event.action": "Add member to group.", "office365.audit.object_id": "ann@corp.example",
             "office365.context.modified_properties": [{"Name": "Group.DisplayName", "NewValue": "Finance-Users"},
                                                       {"Name": "Group.ObjectID", "NewValue": "g-fin"}]},
            {**base, "event.action": "Update user.", "office365.audit.object_id": "bob@corp.example",
             "office365.context.modified_properties": [{"Name": "AccountEnabled", "NewValue": "False"},
                                                       {"Name": "Department", "NewValue": "Sales"}]},
            {**base, "event.action": "Consent to application.", "user.email": "cyd@corp.example",
             "office365.audit.object_id": "sp-77", "office365.context.modified_properties": [
                 {"Name": "ConsentContext.IsAdminConsent", "NewValue": "True"},
                 {"Name": "ConsentAction.Permissions", "NewValue": "Mail.ReadWrite"},
                 {"Name": "TargetId.ServicePrincipalNames", "NewValue": "app-77"}]}]


async def _customer_for(engines, box, label):
    from masterblaster.core import tenancy
    from masterblaster.core.audit import Actor
    from masterblaster.core.db import scoped_session
    from masterblaster.core.models import Customer as CustomerRow
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, Actor.system("test"), name=f"T-{uuid.uuid4().hex[:6]}",
                                             siem_type="fake", settings={"customers": label})
        await tenancy.sync_customers(s, box, Actor.system("test"), tenant)
        return await s.scalar(select(CustomerRow).where(CustomerRow.tenant_id == tenant.id))


@pytest.mark.parametrize(("mode", "kinds"), [
    ("off", set()), ("privileged", {"admin_consent_granted"}),
    ("all", {"group_membership_added", "account_disabled", "admin_consent_granted"})])
async def test_audit_log_changes_become_alerts_by_setting(engines, box, mode, kinds):
    from masterblaster.core.db import scoped_session
    from masterblaster.machine import collect
    from masterblaster.sources.models import PostureChange
    from masterblaster.sources.posture import Draft, reported_from_audit_log
    customer = await _customer_for(engines, box, f"aud-{mode}")
    now = datetime.now(UTC)
    fake = FakeSekoia(make_events() + _fresh_directory_events(now))
    c = sekoia(fake, audit_change_alerts=mode)
    res = await collect.collect_customer(engines["app"], c, customer, until=now)
    assert not res.errors
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        changes = (await s.scalars(select(PostureChange))).all()
        assert {ch.kind for ch in changes} == kinds and all(ch.origin == "audit_log" for ch in changes)
        assert all(ch.source_id is None and ch.publish for ch in changes)
        if mode == "all":                                   # the BloodHound diff of the same membership: not again
            d = Draft("group_membership_added", "ANN@CORP.EXAMPLE", "FINANCE-USERS@CORP.EXAMPLE", "identity", "group",
                      None, None, {}, next(ch.subject_entity_id for ch in changes if ch.kind.startswith("group")))
            assert await reported_from_audit_log(s, customer.id, d, now)
    # a re-read of the same events (re-collection) records nothing twice
    from masterblaster.machine.models import TelemetryWatermark
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        await s.execute(delete(TelemetryWatermark).where(TelemetryWatermark.stream == "directory_change"))
    await collect.collect_customer(engines["app"], c, customer, until=now)
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        assert len((await s.scalars(select(PostureChange))).all()) == len(kinds)


async def test_recollect_rebuilds_the_same_context(engines, box):
    from masterblaster.core.access import context_for, create_user
    from masterblaster.core.audit import Actor
    from masterblaster.core.db import scoped_session
    from masterblaster.machine import collect, recollect
    from masterblaster.machine.models import IdentityPlatformSeen, SiemAlert, TelemetryWatermark
    customer = await _customer_for(engines, box, "recollect")
    fake = FakeSekoia(make_events())
    c = sekoia(fake)
    await collect.collect_customer(engines["app"], c, customer, until=NOW + timedelta(minutes=5))

    async def platform_rows():
        async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
            return sorted((str(r.identity_id), r.platform, r.count) for r in
                          (await s.scalars(select(IdentityPlatformSeen))).all())
    before = await platform_rows()
    assert before
    async with scoped_session(engines["app"], all_customers=True) as s:
        admin = await create_user(s, Actor.system("test"), email=f"a-{uuid.uuid4().hex[:6]}@example.com",
                                  password=secrets.token_urlsafe(16), soc_role="admin")
    ctx = await context_for(engines["app"], admin)
    async with scoped_session(engines["app"], all_customers=True) as s:
        cleared = await recollect.recollect(s, ctx, customer.id, 7, now=NOW + timedelta(minutes=5))
    assert cleared["identity_platform_seen"] == len(before) and not await platform_rows()
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        wms = (await s.scalars(select(TelemetryWatermark))).all()
        assert {w.stream for w in wms} >= {"sign_in", "alert"} and all('"caught_up": false' in w.cursor for w in wms)
        assert not (await s.scalars(select(SiemAlert))).all()
    await collect.collect_customer(engines["app"], c, customer, until=NOW + timedelta(minutes=5))
    assert await platform_rows() == before                      # the same context, rebuilt (not doubled)
