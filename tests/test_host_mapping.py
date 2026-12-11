"""Host (endpoint) sources through the canonical schema (masterblaster/schema/host.yml, docs/HOST_SCHEMA.md).

1. Every host record a mapping makes is valid against the schema.
2. Adding an EDR is one mapping file: a made-up EDR's file takes its events over from the generic ECS source, both
   collection paths read it (native == raw), and nothing else changes.
"""
from __future__ import annotations

from datetime import timedelta

import pytest

from masterblaster.connectors.base import CanonicalStream
from masterblaster.connectors.catalog import LogicalQuery
from masterblaster.connectors.sekoia import summaries
from masterblaster.connectors.sekoia import telemetry as st
from masterblaster.normalization import mapping as idmap
from masterblaster.normalization import schema as sch
from tests.test_identity_mapping import KIND, public
from tests.test_summaries import CUSTOMER, NOW, FakeSekoia, fold, iso, make_events, raw_records, sekoia

HOST_STREAMS = (CanonicalStream.PROCESS_START, CanonicalStream.NETWORK_CONNECTION, CanonicalStream.AUTHENTICATION)


def test_every_host_record_is_valid():
    seen = set()
    for ev in make_events():
        for stream in HOST_STREAMS:
            for rec in st.to_records(stream, "", ev):
                kind = KIND[rec["type"]]
                if sch.is_identity(kind):
                    continue
                seen.add(kind)
                assert sch.validate(kind, public(kind, rec)) == [], rec
    assert seen == {"process", "network_connection", "logon"}


def test_generic_source_leaves_claimed_events_alone():
    """CrowdStrike's events are read by its own file only; Entra / Office 365 / draft identity events never become
    log-ons through the generic ECS source."""
    cs = [e for e in make_events() if e.get("sekoiaio.intake.dialect") == "crowdstrike falcon"]
    ecs = next(m for m in idmap.for_siem("sekoia") if m.source == "ecs_endpoint")
    for ev in cs:
        assert ecs.to_records({**ev, "event.category": "process"}) == []
    process = next(rm for rm in ecs.records if rm.kind == "process")
    logon = next(rm for rm in ecs.records if rm.kind == "logon")
    assert {m.source for m in process.yields} == {"crowdstrike_falcon", "masterblaster"}    # + posted records
    assert {"entra_id", "office365", "okta", "duo", "google_workspace"} <= {m.source for m in logon.yields}
    assert idmap.for_siem("sekoia")[0].source == "ecs_endpoint"            # generic sources' terms come first


# --- adding an EDR: one file ----------------------------------------------------------------------------------------
ACME = {"source": "acme_edr", "title": "Acme EDR (made up)", "siems": {"sekoia": {
    "status": "draft", "collect_with": "process_start",
    "recognize": {"field": "sekoiaio.intake.dialect", "eq": "acme edr"},
    "raw_terms": {"process_start": ['sekoiaio.intake.dialect:"acme edr"'],
                  "authentication": ['acme.kind:"logon"']},
    "records": {
        "process": {"when": {"field": "acme.kind", "eq": "exec"}, "fields": {
            "host_id": {"from": "acme.sensor"}, "host_name": {"from": "acme.computer"},
            "image_path": {"from": "acme.image"}, "parent_path": {"from": "acme.parent"},
            "user_name": {"from": "acme.user"},
            "account": {"fn": {"name": "domain_account", "args": {"user": "acme.user", "domain": "acme.domain"}}}}},
        "logon": {"collect_with": "authentication", "when": {"field": "acme.kind", "eq": "logon"}, "fields": {
            "account": {"fn": {"name": "domain_account", "args": {"user": "acme.user", "domain": "acme.domain"}}},
            "host_id": {"from": "acme.sensor"}, "host_name": {"from": "acme.computer"},
            "logon_type": {"from": "acme.how", "map": {"rdp": 10, "console": 2}, "map_only": True}}}}}}}


def acme_events() -> list[dict]:
    """Acme's own shape; tagged with ECS categories too, as many intakes are, so the generic source WOULD read them."""
    t0, out = NOW - timedelta(days=1), []
    for i in range(30):
        base = {"timestamp": iso(t0 + timedelta(minutes=11 * i)), "sekoiaio.intake.dialect": "acme edr",
                "acme.sensor": f"acme-{i % 3}", "acme.computer": f"ws-{i % 3}", "acme.user": "ann",
                "acme.domain": "CORP"}
        if i % 3:
            out.append({**base, "event.category": "process", "acme.kind": "exec",
                        "acme.image": "C:\\Tools\\tool.exe" if i % 2 else "C:\\Windows\\cmd.exe",
                        "acme.parent": "C:\\Windows\\explorer.exe"})
        else:
            out.append({**base, "event.category": "authentication", "acme.kind": "logon",
                        "acme.how": "rdp" if i % 2 else "console"})
    return out


@pytest.fixture
def with_acme(monkeypatch):
    base = idmap.mappings()
    monkeypatch.setattr(idmap, "mappings", lambda: base + (ACME,))
    idmap.for_siem.cache_clear()
    monkeypatch.setattr(st, "STREAM_TERMS", st.stream_terms())
    monkeypatch.setattr(summaries, "SPECS", summaries.build_specs())
    yield
    idmap.for_siem.cache_clear()


def test_without_its_file_the_generic_source_reads_it_badly():
    recs = [r for ev in acme_events() for r in st.to_records(CanonicalStream.PROCESS_START, "", ev)]
    assert recs and {r["image_path"] for r in recs} == {"unknown"}            # ECS fields absent: unusable


def test_a_new_edr_is_one_mapping_file(with_acme, monkeypatch):
    monkeypatch.setattr(summaries, "ROW_CAP", 7)                # forces the cap-splitting path on every query
    events = acme_events() + make_events()
    procs = [r for ev in acme_events() for r in st.to_records(CanonicalStream.PROCESS_START, "", ev)]
    assert len(procs) == 20 and {r["host_id"] for r in procs} == {"acme-1", "acme-2"}
    assert {r["image_path"] for r in procs} == {"C:\\Tools\\tool.exe", "C:\\Windows\\cmd.exe"}
    assert {r["account"] for r in procs} == {"CORP\\ann"}
    logons = [r for ev in acme_events() for r in st.to_records(CanonicalStream.AUTHENTICATION, "", ev)]
    assert len(logons) == 10 and {r["logon_type"] for r in logons} == {2, 10}    # once each: not also read by ECS
    assert 'sekoiaio.intake.dialect:"acme edr"' in st.STREAM_TERMS[CanonicalStream.PROCESS_START]
    queries = {CanonicalStream.PROCESS_START: LogicalQuery.PROCESS_SUMMARY,
               CanonicalStream.AUTHENTICATION: LogicalQuery.LOGON_SUMMARY}
    for stream, q in queries.items():                                   # native == raw, Acme included
        c = sekoia(FakeSekoia(events, row_cap=7))
        raw = fold(raw_records(c, stream), weighted=False)
        s = c.summarize(CUSTOMER, q, NOW - timedelta(days=7), NOW + timedelta(seconds=1))
        assert s.complete, s.note
        assert fold(s.records, weighted=True) == raw
        assert any(r.get("host_id") == "acme-1" or r.get("dest_host_id") == "acme-0" for r in s.records)


# --- posting host records in the schema itself ------------------------------------------------------------------------
def posted_host_events() -> list[dict]:
    """A producer with no intake (a script, an in-house agent) sends records under masterblaster.host.*."""
    t0, out = NOW - timedelta(hours=5), []
    for i in range(9):
        p = "masterblaster.host.process."
        out.append({"timestamp": iso(t0 + timedelta(minutes=13 * i)), "masterblaster.host.record": "process",
                    p + "host_id": "agent-x", p + "host_name": "kiosk-1",
                    p + "image_path": f"C:\\Kiosk\\app{i % 2}.exe", p + "account": "CORP\\kiosk", p + "os": "windows"})
    for i in range(4):
        n = "masterblaster.host.network_connection."
        out.append({"timestamp": iso(t0 + timedelta(minutes=17 * i)), "masterblaster.host.record": "network_connection",
                    n + "host_id": "agent-x", n + "host_name": "kiosk-1", n + "local_ip": "10.1.1.5",
                    n + "local_port": "8443", n + "remote_ip": "203.0.113.9", n + "remote_port": 50000 + i,
                    n + "direction": "inbound"})
    out.append({"timestamp": iso(t0), "masterblaster.host.record": "logon",
                "masterblaster.host.logon.account": "CORP\\kiosk", "masterblaster.host.logon.host_id": "agent-x",
                "masterblaster.host.logon.host_name": "kiosk-1", "masterblaster.host.logon.logon_type": 2,
                "event.category": "authentication"})                # tagged like a log-on: still read once
    return out


def test_posted_host_records_are_read(monkeypatch):
    monkeypatch.setattr(summaries, "ROW_CAP", 7)
    recs = {s: [r for ev in posted_host_events() for r in st.to_records(s, "", ev)] for s in HOST_STREAMS}
    assert len(recs[CanonicalStream.PROCESS_START]) == 9 and len(recs[CanonicalStream.NETWORK_CONNECTION]) == 4
    assert [r["local_port"] for r in recs[CanonicalStream.NETWORK_CONNECTION]][0] == 8443        # "8443" -> int
    assert [(r["type"], r["logon_type"]) for r in recs[CanonicalStream.AUTHENTICATION]] == [("auth", 2)]
    for s in HOST_STREAMS:
        for r in recs[s]:
            kind = KIND[r["type"]]
            assert sch.validate(kind, public(kind, r)) == [], r
    events = make_events() + posted_host_events()
    queries = {CanonicalStream.PROCESS_START: LogicalQuery.PROCESS_SUMMARY,
               CanonicalStream.NETWORK_CONNECTION: LogicalQuery.NETWORK_SUMMARY,
               CanonicalStream.AUTHENTICATION: LogicalQuery.LOGON_SUMMARY}
    for stream, q in queries.items():                                   # native == raw, posted records included
        c = sekoia(FakeSekoia(events, row_cap=7))
        raw = fold(raw_records(c, stream), weighted=False)
        s = c.summarize(CUSTOMER, q, NOW - timedelta(days=7), NOW + timedelta(seconds=1))
        assert s.complete, s.note
        assert fold(s.records, weighted=True) == raw
        assert any("agent-x" in (r.get("host_id"), r.get("dest_host_id")) for r in s.records)
