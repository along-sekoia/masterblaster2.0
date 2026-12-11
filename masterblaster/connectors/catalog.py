"""The SIEM-neutral query catalog (docs/TELEMETRY.md, "Query catalog").

MasterBlaster asks every SIEM the same *logical* questions. Each connector translates the ones it can answer natively
(Sekoia: SOL; Elastic: aggregations; ...), and the collector's decision tree picks, per stream and connection:

    native summary (connector.summary_queries() covers the stream)  ->  raw events folded by MasterBlaster
    (connector.fetch)  ->  unavailable (recorded on the watermark, never silently empty)

The answer contract is the same whichever path answers: canonical telemetry records exactly as ``fetch`` returns them
(docs/TELEMETRY.md), plus, for summaries:

    count        how many events the record stands for
    first_seen   ISO time of the earliest of those events
    timestamp    ISO time of the latest of those events (as for a raw record)

So a summary row is exactly as many identical raw records, and the facts it produces are the same. Every translator
must prove it with the parity contract (tests/test_summaries.py): native == fold(raw) on the same events.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from .base import CanonicalStream, Customer


class LogicalQuery(StrEnum):
    SIGNIN_SUMMARY = "signin_summary"      # identity x country x client x app x device, count, first / last
    LOGON_SUMMARY = "logon_summary"        # account x target host x source x logon type x result (+ O365 log-ins)
    PROCESS_SUMMARY = "process_summary"    # host x image x parent x account (+ EDR network accesses)
    NETWORK_SUMMARY = "network_summary"    # host x local address x port x process x remote peer x direction
    RISK_SUMMARY = "risk_summary"          # identity x risk type x level x state (identity-protection detections)
    DIRECTORY_CHANGES = "directory_changes"  # group membership, application consent and account changes, one by one


# what a stream needs, in order; a stream is answered natively only when the connector covers all of them
STREAM_QUERIES: dict[CanonicalStream, tuple[LogicalQuery, ...]] = {
    # no per-identity "latest sign-in" snapshot (removed 2026-11-22): sign-in details stay in the SIEM
    CanonicalStream.SIGN_IN: (LogicalQuery.SIGNIN_SUMMARY, LogicalQuery.RISK_SUMMARY),
    CanonicalStream.AUTHENTICATION: (LogicalQuery.LOGON_SUMMARY,),
    CanonicalStream.PROCESS_START: (LogicalQuery.PROCESS_SUMMARY,),
    CanonicalStream.NETWORK_CONNECTION: (LogicalQuery.NETWORK_SUMMARY,),
    CanonicalStream.DIRECTORY_CHANGE: (LogicalQuery.DIRECTORY_CHANGES,),
}


@dataclass
class Summary:
    records: list[dict[str, Any]] = field(default_factory=list)   # canonical records + count + first_seen
    complete: bool = True            # False: the SIEM could not return everything (reported, never hidden)
    note: str | None = None
    splits: int = 0                  # windows split to fit the SIEM's limits (the collector sizes windows on it)


@runtime_checkable
class SummarySource(Protocol):
    """Optional connector interface: answer catalog entries natively for one customer and time window [start, end).
    ``summarize_many`` (optional): the same for several customers of one tenant at once (one query for all where the
    SIEM can: fewer queries as customers grow); keyed by each customer's ``external_id``."""
    def summary_queries(self) -> set[LogicalQuery]: ...
    def summarize(self, customer: Customer, query: LogicalQuery, start: datetime, end: datetime) -> Summary: ...


def native_queries(connector: Any) -> set[LogicalQuery]:
    fn = getattr(connector, "summary_queries", None)
    return set(fn()) if callable(fn) else set()


def plan(connector: Any, stream: CanonicalStream) -> str:
    """The decision tree for one stream on one connection: ``native`` | ``raw``. (``unavailable`` is decided at run
    time: a raw fetch that raises NotImplementedError.)"""
    needed = STREAM_QUERIES.get(stream)
    if needed and set(needed) <= native_queries(connector):
        return "native"
    return "raw"
