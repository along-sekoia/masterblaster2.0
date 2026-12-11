"""Sekoia translators for the query catalog: SOL through the notebooks query API (READ ONLY).

    POST /v1/notebooks/queries/runs            {"query_definition": {"ql_query": <SOL>, "community_uuids": [...]}}
    GET  /v1/notebooks/queries/runs/{uuid}     status + result rows, paged (limit <= 1000, offset)

Rules learned validating against live data (2026-11-21), all enforced here:
- SOL returns at most ROW_CAP (10,000) rows and says nothing when it truncates: a result that reaches the cap has its
  window split in half until it fits (down to one second; beyond that it is reported incomplete, never hidden).
- group only by fields that are stable per entity: user.email, not user.id (seen changing on every sign-in); events
  without an email are summarised separately, by user.id.
- never group by long free text (command lines come back empty when grouped); MasterBlaster does not store it anyway.
- at most 16 group-by fields per query: big branches are split into separate queries. Never ``extend``: with an
  ``extend`` stage SOL aggregates only the first 10,000 events, silently.
- every grouped result is checked against a plain count of the same window; a short result is split until it
  adds up (or reported incomplete).
- missing fields: ``== null`` selects them; ``!=`` / ``!in`` include them.
- every query is generated from a source mapping (masterblaster/normalization/sources/*.yml), and its rows go through
  the SAME mapping as raw events (telemetry.to_records), so both paths yield identical records. No vendor field is
  named here.
"""
from __future__ import annotations

import contextvars
import os
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from masterblaster.normalization import mapping as idmap
from masterblaster.scheduler import checkpoint

from ..base import CanonicalStream, Customer
from ..catalog import LogicalQuery, Summary

ROW_CAP = 10_000
PAGE = 1000
FIRST_POLL = 0.25         # seconds before the first status check; doubles up to the connector's poll_seconds
MIN_SPAN = timedelta(seconds=1)

MAX_KEYS = 16            # SOL refuses more than 16 group-by fields ("composite aggregation ... maximum 16 sources")


@dataclass(frozen=True)
class Spec:
    """One SOL query of a catalog entry: one record kind of one source mapping. Group-by fields are the raw fields
    the record's dimension fields read (no ``extend``: with an ``extend`` stage SOL silently aggregates only the first
    10,000 events)."""
    stream: CanonicalStream
    cond: str                      # SOL condition (beside the time window)
    keys: tuple[str, ...]          # group-by fields
    mapping: Any                   # the source mapping that builds the records
    kinds: tuple[str, ...]         # its record kind this query answers
    chain: tuple[str, ...] = ()    # identity paths, in order: grouped by the first, the others for rows without it
    per_event: bool = False        # a change log: ``keys`` are the fields to select, one row per event


# --- SOL generated from the source mappings (masterblaster/normalization/sources/*.yml) ----------------------------
def _q(v) -> str:
    return '"' + str(v).replace('"', '\\"') + '"'


def cond_sol(c: dict | None) -> str:
    """A mapping condition as SOL (``!=`` keeps missing fields, ``== null`` selects them)."""
    if not c:
        return ""
    if "all" in c:
        return " and ".join(p for p in (cond_sol(x) for x in c["all"]) if p)
    if "any" in c:
        return "(" + " or ".join(cond_sol(x) for x in c["any"]) + ")"
    if "not" in c:
        return cond_not_sol(c["not"])
    f = c["field"]
    if "eq" in c:
        return f"{f} == {_q(c['eq'])}"
    if "ne" in c:
        return f"{f} != {_q(c['ne'])}"
    if "in" in c:
        return f"{f} in [" + ", ".join(_q(v) for v in c["in"]) + "]"
    return f"{f} != null" if c["exists"] else f"{f} == null"


def cond_not_sol(c: dict) -> str:
    if "all" in c:
        return "(" + " or ".join(cond_not_sol(x) for x in c["all"]) + ")"
    if "any" in c:
        return " and ".join(cond_not_sol(x) for x in c["any"])
    if "not" in c:
        return cond_sol(c["not"])
    f = c["field"]
    if "eq" in c:
        return f"{f} != {_q(c['eq'])}"
    if "ne" in c:
        return f"{f} == {_q(c['ne'])}"
    if "in" in c:
        return " and ".join(f"{f} != {_q(v)}" for v in c["in"])
    return f"{f} == null" if c["exists"] else f"{f} != null"


def _and(*parts: str) -> str:
    return " and ".join(p for p in parts if p)


def mapping_specs(stream: str, kinds: tuple[str, ...]) -> list[Spec]:
    """One query per (source, record kind). Condition: the source's ``recognize``, the record's ``when`` and, for a
    generic (fallback) source, NOT every source that claims these events. Grouped records: group-by fields are the
    paths the record's DIMENSION fields read, the identity's first path only (the others are fallbacks, see
    ``_rows``); condition fields are not grouped (the query already applied them; a list field such as
    ``event.category`` would count an event once per value). Change logs: one row per event, every field."""
    out = []
    for m in idmap.collected_with("sekoia", stream):
        for rm in m.records:
            if rm.kind not in kinds or rm.collect_with != stream:
                continue
            chain = tuple(m.identity_paths(rm))
            cond = _and(cond_sol(m.recognize), cond_sol(rm.when), *[cond_not_sol(o.recognize) for o in rm.yields])
            if rm.per_event:            # change logs: every field the record reads, one row per event (``_listed``)
                fields = tuple(dict.fromkeys(["timestamp", *idmap.cond_fields(m.recognize),
                                              *rm.paths(("dimension", "state", "detail"))]))
                out.append(Spec(CanonicalStream(stream), cond, fields, m, (rm.kind,), per_event=True))
                continue
            keys = tuple(k for k in rm.field_paths(("dimension",)) if k not in chain[1:])
            if len(keys) > MAX_KEYS:
                raise ValueError(f"{m.source}/{rm.kind}: {len(keys)} group-by fields (SOL allows {MAX_KEYS})")
            out.append(Spec(CanonicalStream(stream), cond, keys, m, (rm.kind,), chain=chain))
    return out


def build_specs() -> dict[LogicalQuery, list[Spec]]:
    return {
        LogicalQuery.SIGNIN_SUMMARY: mapping_specs("sign_in", ("sign_in", "auth_method")),
        # Windows / EDR log-ons, and identity sources read with them (Office 365 audit sign-ins)
        LogicalQuery.LOGON_SUMMARY: mapping_specs("authentication", ("logon", "sign_in", "auth_method", "risk")),
        # processes, and the network accesses some EDRs embed in them (CrowdStrike)
        LogicalQuery.PROCESS_SUMMARY: mapping_specs("process_start", ("process", "network_connection")),
        LogicalQuery.NETWORK_SUMMARY: mapping_specs("network_connection", ("network_connection",)),
        LogicalQuery.RISK_SUMMARY: mapping_specs("sign_in", ("risk",)),
        LogicalQuery.DIRECTORY_CHANGES: mapping_specs("directory_change", ("group_membership", "app_consent",
                                                                           "account_change")),
    }


SPECS = build_specs()


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def window(start: datetime, end: datetime) -> str:
    return f'timestamp >= "{_iso(start)}" and timestamp < "{_iso(end)}"'


def aggregate_sol(cond: str, keys, start: datetime, end: datetime) -> str:
    return (f"events | where {window(start, end)} and {cond} "
            f"| aggregate n=count(), first=min(timestamp), last=max(timestamp) by {', '.join(keys)}")


def count_sol(cond: str, start: datetime, end: datetime, by: str = "") -> str:
    """The window's event count, grouped (by ``by``, else ``COUNT_BY``): a plain ``count()`` that matches nothing takes
    Sekoia 30-40 s to answer (measured 2026-11-21), the grouped form ~1.3 s either way; missing values still form a
    group."""
    where = f"{window(start, end)} and {cond}" if cond else window(start, end)
    return f"events | where {where} | aggregate n=count() by {by or COUNT_BY}"


# a single-valued field every Sekoia event has: grouping by a LIST field counts an event once per value
# (UpdateInboxRules tagged [email, file] counted twice, seen 2026-11-22), which would break the completeness check
COUNT_BY = "sekoiaio.intake.dialect"
# the customer (community) an event belongs to: one query for several customers groups by it (verified 2026-11-23)
CUSTOMER_FIELD = "sekoiaio.customer.community_uuid"
# completeness counts: "near_cap" (default) only when a result comes near the row cap, the one way SOL truncates now
# that no query uses ``extend`` (verified 2026-11-23: 60 grouped queries over 3 days, none near the cap, every one
# equal to its count except today's still-filling window); "always": after every grouped query
VERIFY = os.environ.get("MB_SOL_VERIFY", "near_cap")
NEAR_CAP = 0.9                 # of ROW_CAP: a result this full is checked against a count
PARALLEL = max(1, int(os.environ.get("MB_SOL_PARALLEL", "3")))     # queries of one stream window at a time


class SolStats:
    """What a connector asked SOL (thread-safe): runs, pages, rows, splits, completeness counts (measurement)."""

    def __init__(self):
        self._c: Counter = Counter()
        self._lock = threading.Lock()

    def add(self, **kw: int) -> None:
        with self._lock:
            self._c.update(kw)

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self._c)


def stats_of(connector) -> SolStats:
    return connector.__dict__.setdefault("sol_stats", SolStats())


def _ids(customers) -> list[str]:
    return [c.external_id for c in (customers if isinstance(customers, list | tuple) else [customers])]


class SolRunner:
    """Runs SOL for one connector (its authenticated client) and returns every result row."""

    def __init__(self, connector, poll_seconds: float | None = None, timeout: float | None = None):
        self.c = connector
        self.poll = connector.poll_seconds if poll_seconds is None else poll_seconds
        self.timeout = connector.job_timeout if timeout is None else timeout
        self.stats = stats_of(connector)

    def rows(self, customers, sol: str) -> list[dict[str, Any]]:
        """Every row of one SOL query over one customer or several (``customers``: a customer or a list). With a
        resume checkpoint (scheduler): the run id is saved when the run starts and the rows page by page, so a
        stopped job resumes where it was: a finished query is not asked again, a half-read one continues at its next
        page (or re-runs if the SIEM no longer has the run)."""
        ids = _ids(customers)
        store = checkpoint.current()
        key = checkpoint.key_of("sol", ids[0] if len(ids) == 1 else ids, sol)
        saved = store.get(key) if store else None
        if saved and saved.get("done"):
            return saved["rows"]
        if saved and saved.get("run"):
            try:
                return self._read_run(store, key, saved["run"], list(saved.get("rows") or []))
            except (RuntimeError, TimeoutError):  # SekoiaError is a RuntimeError
                pass                              # the SIEM dropped the run (expired, failed): ask again
        run = self.c._req("POST", "/v1/notebooks/queries/runs", retry=True, json={
            "community_uuid": ids[0], "query_definition": {"ql_query": sol, "community_uuids": ids}})["uuid"]
        self.stats.add(sol_runs=1)
        if store:
            store.put(key, {"run": run, "rows": [], "done": False})
        return self._read_run(store, key, run, [])

    def _read_run(self, store, key: str, run: str, out: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Read a run's rows, polling while it runs: the first checks come quickly (most counts finish in about a
        second), then the wait doubles up to ``poll`` (2 s), so a long aggregate costs few polls."""
        deadline = time.monotonic() + self.timeout
        wait = min(FIRST_POLL, self.poll)
        while True:
            page = self.c._read(f"/v1/notebooks/queries/runs/{run}", limit=PAGE, offset=len(out)) or {}
            status = page.get("status")
            if status in ("failed", "error", "cancelled", "canceled"):
                raise RuntimeError(f"SOL run {status}: {str(page.get('error'))[:300]}")
            if status != "finished":
                if time.monotonic() > deadline:
                    raise TimeoutError("SOL run did not finish")
                self.stats.add(polls=1)
                time.sleep(wait)
                wait = min(wait * 2, self.poll)
                continue
            batch = page.get("results") or []
            out += batch
            self.stats.add(pages=1, rows=len(batch))
            done = not batch or len(out) >= int(page.get("total") or 0)
            if store:
                store.put(key, {"run": run, "rows": out, "done": done})
            if done:
                return out


def _records(spec: Spec, row: dict[str, Any], keys) -> list[dict[str, Any]]:
    """A grouped row -> canonical records via the same mapping as raw events, weighted by its count. The query
    already applied the conditions (the row carries only the fields the record reads)."""
    ev = {k: row[k] for k in keys if row.get(k) is not None and k != CUSTOMER_FIELD}
    ev["timestamp"] = row["last"]
    recs = spec.mapping.to_records(ev, spec.kinds, prefiltered=True)
    for r in recs:
        r.update(count=int(row["n"]), first_seen=str(row["first"]), summary=True)
    return recs


def _by_customer(customers: list, rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Rows of one query -> per customer (a batch carries the customer field; one customer owns every row)."""
    if len(customers) == 1:
        return {customers[0].external_id: rows}
    out: dict[str, list[dict[str, Any]]] = {c.external_id: [] for c in customers}
    for r in rows:
        if r.get(CUSTOMER_FIELD) in out:
            out[r[CUSTOMER_FIELD]].append(r)
    return out


def _total(sol: SolRunner, customers: list, cond: str, start: datetime, end: datetime) -> int:
    sol.stats.add(verify_counts=1)
    by = CUSTOMER_FIELD if len(customers) > 1 else ""
    return sum(int(r["n"]) for r in sol.rows(customers, count_sol(cond, start, end, by)))


def _mark(local: dict[str, Summary], *, split: bool = False, note: str | None = None) -> None:
    for s in local.values():
        if split:
            s.splits += 1
        if note:
            s.complete, s.note = False, note


def _rows(sol: SolRunner, customers: list, cond: str, keys: tuple[str, ...], chain: tuple[str, ...],
          start: datetime, end: datetime, local: dict[str, Summary]) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    """Grouped rows by the identity's first path; rows without it are asked again by the next path (``chain``):
    e.g. email, else object id for service principals. Grouping by every identity path at once would explode the
    rows where a path changes per event (user.id in some tenants)."""
    rows = _grouped(sol, customers, cond, keys, start, end, local)
    if len(chain) < 2 or chain[0] not in keys:
        return rows, keys
    first = chain[0]
    kept = [r for r in rows if r.get(first) not in (None, "")]
    if len(kept) == len(rows):
        return rows, keys
    more, more_keys = _rows(sol, customers, f"{cond} and {first} == null",
                            tuple(chain[1] if k == first else k for k in keys), chain[1:], start, end, local)
    return kept + more, tuple(dict.fromkeys(keys + more_keys))


def _grouped(sol: SolRunner, customers: list, cond: str, keys, start: datetime, end: datetime,
             local: dict[str, Summary]) -> list[dict[str, Any]]:
    """Grouped rows that account for every event of the window. SOL stops at ROW_CAP rows without saying so: a
    result near the cap is checked against a count of the window (or every result, ``MB_SOL_VERIFY=always``) and a
    short or capped one is split in half until it fits (down to one second, then reported incomplete)."""
    k = tuple(keys) + ((CUSTOMER_FIELD,) if len(customers) > 1 else ())
    rows = sol.rows(customers, aggregate_sol(cond, k, start, end))
    if len(rows) < ROW_CAP:
        if VERIFY != "always" and len(rows) < ROW_CAP * NEAR_CAP:
            return rows
        if sum(int(r["n"]) for r in rows) == _total(sol, customers, cond, start, end):
            return rows
    if end - start <= MIN_SPAN:                       # still short within one second: say so, never hide it
        _mark(local, note=f"SOL returned an incomplete result within one second at {_iso(start)}")
        return rows
    _mark(local, split=True)
    sol.stats.add(splits=1)
    mid = start + (end - start) / 2
    return (_grouped(sol, customers, cond, keys, start, mid, local)
            + _grouped(sol, customers, cond, keys, mid, end, local))


def _listed(sol: SolRunner, customers: list, cond: str, fields, start: datetime, end: datetime,
            local: dict[str, Summary]) -> list[dict[str, Any]]:
    """Every event of the window, one row each (change logs). The list is limited to ROW_CAP, so a full one is the
    only sign of more: it is split in half until it fits (with ``MB_SOL_VERIFY=always`` every list is also checked
    against a count)."""
    f = tuple(fields) + ((CUSTOMER_FIELD,) if len(customers) > 1 else ())
    rows = sol.rows(customers, f"events | where {window(start, end)} and {cond} "
                               f"| order by timestamp desc | limit {ROW_CAP} | select {', '.join(f)}")
    if len(rows) < ROW_CAP and (VERIFY != "always" or len(rows) == _total(sol, customers, cond, start, end)):
        return rows
    if end - start <= MIN_SPAN:
        _mark(local, note=f"SOL returned an incomplete event list within one second at {_iso(start)}")
        return rows
    _mark(local, split=True)
    sol.stats.add(splits=1)
    mid = start + (end - start) / 2
    return (_listed(sol, customers, cond, fields, start, mid, local)
            + _listed(sol, customers, cond, fields, mid, end, local))


def _presence(connector, sol: SolRunner, customers: list, start: datetime, end: datetime) -> dict[str, set]:
    """Which intake dialects each customer has events from in the window: ONE query for every source (and every
    customer of a batch), shared by the stream's queries. A customer without events has an empty set."""
    memo = connector.__dict__.setdefault("_presence", {})
    key = (tuple(_ids(customers)), start, end)
    if key not in memo:
        if len(memo) > 512:
            memo.clear()
        sol.stats.add(presence=1)
        batch = len(customers) > 1
        by = f"{CUSTOMER_FIELD}, {COUNT_BY}" if batch else COUNT_BY
        out: dict[str, set] = {c: set() for c in _ids(customers)}
        rows = sol.rows(customers, count_sol("", start, end, by))
        if len(rows) >= ROW_CAP * NEAR_CAP:           # cannot be sure it is all: every source asks for itself
            out = {c: {None} for c in out}
        for r in rows:
            cid = r.get(CUSTOMER_FIELD) if batch else customers[0].external_id
            if cid in out and int(r.get("n") or 0) > 0:
                out[cid].add(r.get(COUNT_BY))
        memo[key] = out
    return memo[key]


def _present_for(connector, sol: SolRunner, customers: list, m: idmap.SiemMapping, start: datetime,
                 end: datetime) -> list:
    """The customers that have this source's events in the window. Known from the dialect count when the source
    declares its dialects (a generic source: any events at all); otherwise (or for events without a dialect) one
    count of the source's own condition, for all the uncertain customers at once."""
    seen = _presence(connector, sol, customers, start, end)
    present, unsure = [], []
    for c in customers:
        ds = seen.get(c.external_id, set())
        if not ds:
            continue
        if m.fallback:
            present.append(c)
        elif m.dialects and None not in ds:
            if ds & set(m.dialects):
                present.append(c)
        else:
            unsure.append(c)
    if unsure:
        memo = connector.__dict__.setdefault("_presence_src", {})
        key = (tuple(_ids(unsure)), m.source, start, end)
        if key not in memo:
            sol.stats.add(presence=1)
            by = CUSTOMER_FIELD if len(unsure) > 1 else ""
            rows = sol.rows(unsure, count_sol(cond_sol(m.recognize), start, end, by))
            if len(unsure) == 1:
                memo[key] = {unsure[0].external_id} if sum(int(r["n"]) for r in rows) else set()
            else:
                memo[key] = {r.get(CUSTOMER_FIELD) for r in rows if int(r.get("n") or 0) > 0}
        present += [c for c in unsure if c.external_id in memo[key]]
    return present


def _answer(sol: SolRunner, spec: Spec, customers: list, start: datetime, end: datetime) -> dict[str, Summary]:
    """One spec for one customer or a batch -> per customer: records, completeness, splits."""
    local = {c.external_id: Summary() for c in customers}
    if spec.per_event:
        rows = _listed(sol, customers, spec.cond, spec.keys, start, end, local)
        for cid, rs in _by_customer(customers, rows).items():
            for row in rs:
                local[cid].records += spec.mapping.to_records({k: v for k, v in row.items() if v is not None},
                                                              spec.kinds)
        return local
    rows, keys = _rows(sol, customers, spec.cond, spec.keys, spec.chain, start, end, local)
    for cid, rs in _by_customer(customers, rows).items():
        for row in rs:
            local[cid].records += _records(spec, row, keys)
    return local


def summarize_many(connector, customers: list, query: LogicalQuery, start: datetime, end: datetime
                   ) -> dict[str, Summary]:
    """One logical query for several customers of one tenant and one window: per spec, one SOL query for every
    customer that has the source (grouped by the customer field), or one per customer when the spec has no room
    left for that field (16 group-by fields). The specs run ``PARALLEL`` at a time. Keyed by external id."""
    sol = SolRunner(connector)
    outs = {c.external_id: Summary() for c in customers}
    work = []
    for spec in SPECS[query]:
        who = _present_for(connector, sol, list(customers), spec.mapping, start, end)
        if not who:
            continue
        room = spec.per_event or len(spec.keys) < MAX_KEYS
        work += [(spec, who)] if (len(who) == 1 or room) else [(spec, [c]) for c in who]
    if len(work) <= 1 or PARALLEL == 1:
        results = [_answer(sol, spec, who, start, end) for spec, who in work]
    else:                                   # each query in its own thread, with the job's checkpoint store
        with ThreadPoolExecutor(max_workers=PARALLEL, thread_name_prefix="mb-sol") as pool:
            futures = [pool.submit(contextvars.copy_context().run, _answer, sol, spec, who, start, end)
                       for spec, who in work]
            results = [f.result() for f in futures]
    for local in results:                   # merged in spec order: the same records whatever the timing
        for cid, s in local.items():
            o = outs[cid]
            o.records += s.records
            o.splits += s.splits
            if not s.complete:
                o.complete, o.note = False, s.note
    return outs


def summarize(connector, customer: Customer, query: LogicalQuery, start: datetime, end: datetime) -> Summary:
    return summarize_many(connector, [customer], query, start, end)[customer.external_id]
